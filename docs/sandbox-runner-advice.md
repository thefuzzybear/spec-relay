# Sandbox and runner advice for Spec Relay

- **Author:** thefuzzybear
- **Date:** 2026-11-11
- **Status:** Accepted choices. The author selected Rust, Docker Sandboxes, and the Rust App Server adapter on 2026-11-11.
- **Scope:** Advice for the [final design](designs/spec-relay-autonomous-feature-harness.md). No implementation or installation.

## Settled language decision

The author selected a full Rust rewrite for Spec Relay's own runtime and services.
This includes execution state, MCP operations, version coordination, recovery, gateway policy, and knowledge coordination.
Existing behavior needs explicit migration contracts and verification.
Codex, database engines, embedding engines, and external analyzers remain separately versioned dependencies.
Porting an adapter does not imply rewriting the upstream tool that it invokes.
The implementation plan must identify any upstream tool that also needs a port.

Rust is an implementation decision. It does not establish an isolation boundary or prove a performance improvement.

## Sandbox advice

The proposed security boundary is a separate microVM for each feature execution.
Inside that boundary, retain one feature worker container with its orchestrator and task agents.
This preserves the author's topology while adding a VM boundary around the feature.
The VM and the feature container remain different objects in lifecycle records.

The author selected local Docker Sandboxes as the first backend for this topology.
Docker documents a separate Linux kernel, private Docker Engine, network mediation, and optional mountless workspace provisioning.
These mechanisms address the requested outer boundary.
They do not establish that our custom worker topology and control channel already work together.
[Docker isolation layers](https://docs.docker.com/ai/sandboxes/security/isolation/).

| Option | Mechanism | Trade-off | Condition that defeats or limits the design |
|---|---|---|---|
| Docker Sandboxes | Give each feature a microVM and use its private Docker Engine for the feature worker. | Reuse an existing VM lifecycle and network layer. Custom provisioning and control need validation. | Required control or gateway access cannot operate within enforced policy, or the backend does not support the host. |
| Ordinary Docker Engine | Give each feature a container under the available engine, with restricted mounts and network access. | Fewer layers and existing container tooling. Kernel and engine boundaries depend on the deployment. | A shared engine compromise or host-facing interface crosses the intended feature boundary. |
| A dedicated VM supervisor | Spec Relay controls separate Linux VMs and their worker containers through another backend. | More lifecycle, networking, image, and update work. The platform owns more security maintenance. | Maintenance cost or missing host support prevents reliable isolation and recovery. |

These are backend choices, not three simultaneous implementation commitments.
The ordinary-container option needs a deployment-specific threat assessment.
Docker explains the distinction between a container kernel boundary and its microVM boundary in the linked isolation documentation.

### Proposed provisioning rules

1. Create a mountless feature sandbox.
2. Transfer an explicitly selected source snapshot through the version service.
3. Exclude host environment files, credential stores, private configuration, and unrelated source.
4. Build or retrieve dependencies within the feature environment from approved sources.
5. Start the feature worker from a pinned image identity.
6. Grant only the service access required by the approved runbook.

Do not carry host `node_modules` symlinks into the sandbox.
Dependency caches need a separate read-only or copy-based design with integrity checks and compatible runtime versions.
The feature database needs a declared baseline and restricted worker access.
Schema application remains a coordinator operation.

Docker's ordinary `sbx run` shares the current host directory when the caller supplies no path.
Use explicit mountless creation for the proposed flow.
The same architecture documentation describes mounts and persistence.
[Docker workspace architecture](https://docs.docker.com/ai/sandboxes/architecture/).

### Proposed boundary rules

Disable SSH agent forwarding, shared writable skills, clipboard bridges, and unnecessary host integrations.
Permit only explicit network destinations and required service endpoints.
Expose constrained version, knowledge, and gateway operations to the feature.
Never expose host shell execution or a host Docker socket through MCP.
Apply quotas and authorization outside the feature, where a compromised worker cannot edit them.

Docker documents host-side STDIO MCP servers and optional forwarded SSH authority.
These are explicit bridges that require policy, even when raw keys remain outside the VM.
[Docker security model](https://docs.docker.com/ai/sandboxes/security/).

Use Docker's provider credential injection only where its pinned implementation satisfies the required policy.
Use Spec Relay service gateways for resource and operation limits that domain authorization cannot express.
Do not enable an OAuth passthrough that sends a real token into the feature.
Docker documents host-side header injection and an explicit passthrough exception.
Its custom-secret interface remains experimental.
[Docker credentials](https://docs.docker.com/ai/sandboxes/configuration/credentials/).

All agents within the feature still share that feature's security boundary.
Fresh review context supports independent reasoning. It does not prove isolation from a malicious sibling agent.

## Runner advice

The author selected a Rust adapter for Codex App Server, with Codex inside the feature worker container.
The trusted harness owns run state outside the container.
A small worker bridge transports restricted runner operations across the boundary.
App Server communicates with its local Rust adapter through standard input and output.
The application receives normalized progress from the harness.

OpenAI documents App Server for custom clients with history, approvals, and streamed events.
It supplies JSON-RPC and a default STDIO transport.
Its WebSocket transport is currently experimental.
[Codex App Server](https://learn.chatgpt.com/docs/app-server).

| Option | Mechanism | Trade-off | Condition that defeats or limits the design |
|---|---|---|---|
| Rust App Server adapter | Control the Codex process through its versioned protocol inside the feature. | Fits the proposed application. Requires protocol compatibility tests and an adapter. | Required authentication, agent control, or restoration cannot work through the pinned protocol. |
| Codex SDK bridge | Call an SDK through a separate process controlled by Rust. | Reduces some protocol handling but adds another runtime and bridge. | The bridge obscures required events or conflicts with the intended Rust service boundary. |
| A custom model execution loop | Implement model calls, tool dispatch, history, and orchestration in Rust. | Gives direct runtime control but makes Spec Relay responsible for more agent behavior. | Rebuilding the agent runtime consumes the project or fails to preserve required behavior. |

The SDK remains a valid alternative for a simpler job service.
OpenAI distinguishes SDK automation from App Server integration for a custom client.
The proposed application needs the latter controls.
[Codex SDK guidance](https://learn.chatgpt.com/docs/codex-sdk).

### Proposed division of responsibility

| Component | Responsibility |
|---|---|
| Rust harness | Own durable intent, state transitions, permissions, budgets, retries, checkpoints, and completion. |
| Feature orchestrator | Interpret the approved spec, request assignments, coordinate conflicts, and request integration. |
| Runner adapter | Translate allowed lifecycle actions and events. Preserve session and attempt identities. |
| Codex runtime | Execute agent turns and the tools granted to that feature. |
| Version and knowledge services | Enforce source identity, reservations, integration rules, and scoped retrieval. |
| Credential gateways | Authorize external operations, supply provider credentials, and record outcomes. |

Expose conceptual actions such as start, continue, interrupt, inspect, and recover through the adapter.
Keep this application interface separate from both MCP and Codex's wire protocol.
An MCP task claim does not itself start a native agent.
The execution layer must create or dispatch the agent and record the resulting identity.

Use a separate context for each task and each review.
Apply the Luna coding and Luna review policy through the supported runner controls.
The orchestrator may request native child agents where the pinned runtime supports them.
The harness must observe their lifecycle and reconcile them after interruption.
Do not assume that separate App Server threads are native parent-child agents.
That relationship needs an explicit compatibility probe before this choice becomes implementation-ready.

Persist accepted task packets, source revisions, and check evidence independently of Codex's stored conversation.
Persist conversation data when needed for supported resume behavior.
If that history cannot resume, rebuild the logical task from durable records under a new recorded agent attempt.
Do not interpret a completed turn as completed feature work.

The adapter may satisfy approval requests only within the preauthorized policy.
It must reject permission expansion or report a durable blocker.
Restoring a session must not restore a revoked capability.

### Compatibility work required before production activation

D-24A subsequently selects qualification-first implementation after separate implementation authorization.
The author approved the complete Detailed Implementation section. That design approval does not authorize running these probes.

The local CLI reported `codex-cli 0.162.1` during this documentation review.
Current web documentation can describe a newer protocol.
Pin the intended binary and generate its schema before defining exact wire fields.
The official documentation provides version-specific schema generation and lifecycle methods.
[App Server protocol](https://learn.chatgpt.com/docs/app-server#message-schema).

The eventual verification plan must prove these cases:

1. Run the pinned Codex binary inside the feature worker.
2. Control it through the restricted bridge without a host workspace mount.
3. Assign Luna coding and Luna review with honest model provenance.
4. Observe and reconcile native child agents.
5. Route model authentication through external credential injection without a raw token inside the worker.
6. Recover after worker replacement with persisted or reconstructed logical context.
7. Reject stale generations and revoked service access.
8. Preserve acknowledged source checkpoints before deleting the VM or container.

No combined prototype ran during this advice step.
Backend installation, provider access, and compatibility remain unverified.

## Decision state

The author selected Rust.
The author also approved Docker Sandboxes as the outer backend and Codex App Server behind a Rust runner adapter.
The [technical plan](designs/spec-relay-autonomous-feature-harness.md#technical-plan-architecture) records both selections.
Approval selects these components. It does not establish their combined compatibility.
The author approved the Technical Plan on 2026-11-11.
Later D-01 through D-30 decisions and the approved closing contracts resolve the architecture and interface design.
Exact candidate inputs, finite operator setup values, and actual compatibility evidence remain qualification requirements.
The final predecessor reconciliation found no unresolved contradiction with the approved design.

## Accepted database and context resolution

The author accepted C-01 through C-16 through the resolution gate.
C-09 selects R-09A: one bounded trusted database microVM outside feature workers.
It hosts shared PostgreSQL with private feature databases.
The backend must qualify CPU, RAM, process, and virtual-disk ceilings. Unsupported controls block that profile.
A feature can still pressure shared database availability within this envelope.
The design claims no per-feature database availability isolation.
No worker receives database administration, backend lifecycle, or host socket access.

The snapshot profile uses trusted pinned PostgreSQL dump/restore tools and purpose-bound read authority.
It requires checked restoration before database-dependent cleanup.
The instruction bundle preserves applicable repository rules through startup, compaction, and recovery without host mounts.
Worker and operator interfaces retain separate typed routes and closed commands.
These are document selections rather than measured capabilities or permission to start services.
Exact artifacts, finite operator values, and passing qualification remain required.
