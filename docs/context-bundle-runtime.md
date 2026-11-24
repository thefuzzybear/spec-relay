# Context bundle runtime status

The `context_bundle_capabilities` MCP tool and generic CLI `call` command report the integration boundaries for the context bundle work.

The first 50 tool definitions remain pinned to the 0.6.0 compatibility fixture. Walkthrough tools and capability reporting are appended after those definitions. Existing CLI commands and MCP call behavior remain available.

`context_bundle_validate` accepts draft records through `tools/call` or `ub-execute call`. It returns structural and obligation findings. Draft source labels do not establish authority, and draft validation never marks a bundle freeze-ready.

The planning, baseline, budget, task map, retrieval, and walkthrough contracts are versioned Python interfaces. Current runtime wiring is partial:

- Existing run tools remain the supported run lifecycle.
- Existing `task_context`, `task_readiness`, and `workflow_status` tools provide read-only information for legacy run tasks. They do not yet build profile-specific P3 briefing packets.
- Draft bundle inspection is available. It does not write planning state or approve a freeze.
- Walkthrough evidence requires a configured acceptance profile and an injected host verifier. The verifier must read each referenced artifact and bind its bytes, source identity, observation, candidate revision, runtime, environment, and served builds. Without it, recording an observation fails closed and `run_complete` remains blocked. `run_complete` checks the saved verified observations against current identity.
- `TaskDashboardObservationAdapter` captures loopback HTTP responses and read-only SQLite rows from the owned task-dashboard fixture. It can also accept a `DashboardBrowserHost` supplied by trusted server composition. The host must execute the approved step and verify the exact browser actions, screenshot, DOM, URL, context, and served builds. The adapter stores bounded evidence in an owner-only directory and verifies it again before use. A profile that requires browser evidence stays blocked when that host is absent. The current local CUA browser does not provide this attestation interface.
- `IsolatedDashboardBrowserHost` is an optional macOS implementation for the disposable dashboard. It starts an explicitly SHA-pinned Chrome executable with a private debugging pipe, a new owner-only profile, and `--use-mock-keychain`. An OS network rule permits outbound connections only to a host-owned proxy; that proxy forwards only the exact fixture origin. The host fails closed if this containment cannot start. On the tested host, Chrome cannot initialize its renderer sandbox inside this outer sandbox, so real browser capture remains unavailable. The host does not disable Chrome's sandbox. Its configured procedure records the browser response, DOM, PNG, and actions, and a supplied host key signs the capture. Verification requires the same live browser process, current fixture page, and build IDs. Close the host after the walkthrough; its profile remains for inspection. It does not isolate other processes with the same UID.
- Authenticated planning state can be replayed through `context_planning_state` when the embedding host injects its `AuthorityVerifier` provider. The runtime keeps that planning ledger in a separate `context-bundles.sqlite3` file. Planning transitions still use the typed `PlanningEventStore` methods with host-issued receipts and exact authority targets; MCP does not accept raw transition payloads or receipts.
- Baseline profile capture and task map adjustments do not yet have runtime profile adapters.
- `context_retrieve` accepts a typed namespace and bounded query through an injected retriever. Without that adapter it returns `unavailable` and no hits. Semantic retrieval requires the retrieval profile admission and a ready MLX adapter; the runtime does not create or download a model.
- The package includes a private Unix-socket authority service and a P0 provider. The host must inject a signer and a trusted signature verifier for the exact policy. The service stores policy state, receipts, signed audit records, and freeze leases in SQLite. It does not install or start a service.
- The service can revoke exact receipts and its active policy. It records each revocation in a signed audit entry. A held freeze lease blocks receipt and policy revocation. The current policy must grant the matching revocation action.
- The runtime does not compose this provider into MCP by default. Host code must pass the provider to `AuthorityVerifier`. Without that composition, host authority remains unavailable. Local contract validation does not grant authority to change planning state or execution policy.
- The service checks the Unix-socket peer UID. This identifies the local account. It does not prove human presence or protect against another process with the same UID. This repository has no admitted production signer or policy bootstrap channel. The fixture and tests do not qualify one.
- The provider allows read admissions for one operation. It allows write admission only when the exact planning-freeze lease is held. It rejects other writes because the P0 provider API has no generic lease release hook for those transitions.
- Pilot and release qualification are not claimed by this status response.

The Python retrieval interface accepts injected, typed index and embedding boundaries. Integrators must provide an admitted service, enforce namespace authorization and freshness, and supply current qualification evidence before enabling retrieval. Do not download models or dependencies as part of a tool call.

Use the public catalog to inspect current argument schemas. The `call` command and MCP `tools/call` route through the same validator and runtime methods.
