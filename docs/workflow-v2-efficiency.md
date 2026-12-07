# Local context and bounded results

These additive operations prepare context and measure usage. They do not change acceptance rules, original journals, owners, budgets, or saved release pins.
Use them only on a release that exposes them. Keep the original operations for existing callers.
Deployment and installation require separate authorization.

## Prepare locally before assigning a model

Call `workflow_v2_context_prepare` with `workflow_input`, `repository_root`, `task_id`, `state_path`, and a separate private `state_dir`.
The state directory must use an absolute canonical path without symlinks. Do not use a journal file as this directory.
Keep shared context and usage state beside canonical parent state, outside temporary task worktrees. Preserve artifacts while live agents reference them. This layer does not evict canonical history.
Optional fields are `role`, `prepare_options`, and `max_bytes`. The default role is `implementation`.
`prepare_options` accepts only the existing `safeguards_profile`, `profile_path`, `parser_cache_dir`, and `paths` options.
Preparation runs the existing local embedding and safeguard preflight. It never adopts defaults or appends a journal event.
Required source and runtime checks still run on each request. A cache hit cannot make a missing embedding or stale source valid.
No generative local model, paid model, API credential, or new service is required by this layer.

The result uses a bounded envelope. If `complete_inline` is false, read the complete manifest from its artifact reference first.
The manifest identifies:

- The complete normative task contract, including exact requirements, tests, scope, checks, constraints, and safeguards.
- Current journal state and local discovery references. Discovery remains unqualified.
- The full original preparation result and any remaining blockers.
- A role-specific agent request and a stable common context reference.

Read every page of both `required_reads` artifacts before assigning implementation or review.
The stable contract is serialized once under its SHA-256 digest. Changing state appears in a separate artifact.
Reuse a contract only when its complete bytes and identity match. File modification times do not establish validity.
All original gates remain authoritative. `dispatch_authorized` and `acceptance_evidence` are always false.

Supported roles are `curator`, `implementation`, the five declared Luna review roles, and `terra_adversarial`.
Luna review packets remain blocked until current checks and safeguards pass. Terra also requires all five Luna reviews.
Honor `agent_request.action`. Never spawn a model for `blocked` or `no_assignment`.
For a new agent, use a fresh context with `fork_turns="none"` where the host supports it. Send the common contract first, then role instructions and the current delta.
Do not include the orchestration transcript or other reviewers' findings in an independent reviewer's initial context.
For repairs, resume the recorded implementation owner and send only the new bounded repair context. Do not replace the owner to obtain a clean history.
The resume request leaves `model` and `fork_turns` unset. Preserve the existing owner's model and host session.
The MCP returns a host request. It does not authenticate native spawn settings; `host_spawn_verified` remains false.
Keep the existing independent reviews and source freshness gates.

## Bound a read response

Call `workflow_v2_bounded_call` with a private `state_dir` and `request={"name": TOOL_NAME, "arguments": ORIGINAL_ARGUMENTS}`.
Supported reads are context, parent status, frozen status, code search, exact code chunks, source spans, progress checks, and proof verification.
Mutation, adoption, check execution, and recursive bounded calls are rejected.
The underlying read still performs its normal validation. Its response fields remain unchanged inside the stored result.

`max_bytes` defaults to 16384 and accepts 2048 through 65536.
The budget includes both MCP result representations and reserved JSON-RPC overhead.
Large results become references, not truncated evidence. Errors expose a bounded category without raw exceptions or command output.
No original tool is globally truncated or silently converted to this API.

Call `workflow_v2_artifact_read` with `state_dir`, `artifact_sha256`, and optional `offset` and `max_bytes`.
Use `next_offset` until it is null. Offsets are UTF-8 byte boundaries. The complete result must match its SHA-256 before any page is returned.
Artifacts are private, immutable, and limited to 16 MiB. Symlink targets, changed bytes, and unsafe permissions fail closed.
An artifact reference alone does not establish that a worker read its contents.

## Measure without inventing billing

Local preparation and bounded reads automatically record monotonic duration, result size, and artifact reuse in a separate private SQLite database.
`response_bytes` measures the serialized MCP result body, including both representations. It excludes the outer JSON-RPC envelope and the reserved budget margin.
Telemetry failure cannot change the execution or preparation result.
These measurements do not claim model generation time or OpenAI prompt-cache hits.

Use `workflow_v2_usage_record` for host-supplied per-operation usage deltas. Supply `state_dir` and this exact `record` shape:

```json
{
  "operation_id": "unique-host-response-id",
  "operation": "implementation",
  "kind": "delta",
  "workflow_hash": "unknown",
  "task_id": "A",
  "role": "implementation",
  "model_id": "gpt-6-luna",
  "source": "host_reported",
  "outcome": "completed",
  "context_mode": "clean",
  "metrics": {"input_tokens": null, "cached_input_tokens": null, "output_tokens": null}
}
```

Use a SHA-256 workflow identity when it is available. Labels must contain only letters, digits, underscores, periods, and hyphens, with at most 128 characters.
Sources are `host_reported`, `provider_reported`, `estimated`, or `measured_local`. Source labels are caller reports, not billing attestations.
Outcomes are `completed`, `failed`, `blocked`, or `running`. Context modes are `clean`, `resumed_owner`, `unknown`, or `local`.
Metric fields are `input_tokens`, `cached_input_tokens`, `output_tokens`, `reasoning_tokens`, `subscription_credits_microunits`, `duration_ms`, `response_bytes`, `artifact_bytes`, `artifact_reused`, and `context_contract_reused`.
The two artifact reuse fields are zero-or-one observations of local artifact reuse. They are not provider prompt-cache hits.
Missing values remain unknown. Cached input is a subset of input; reasoning output is a subset of output. Do not add either subset to its total again.
Record host delta counters, not cumulative session counters. Reuse an operation ID only for an exact retry.
Do not place raw prompts, transcripts, arguments, credentials, logs, or unrestricted exceptions in measurement records.
Estimated API prices cannot represent subscription credit deductions.

Call `workflow_v2_usage_report` with `state_dir` and optional `after`, `limit`, `group_after`, `through_sequence`, and `max_bytes`.
Detail records paginate through `next_after`. Summary groups paginate independently through `next_group_after`.
Retain `through_sequence` across pages to keep the same reporting snapshot.
Groups keep workflow, task, model, role, operation, source, and outcome separate. Unknown counts are reported separately from measured totals.
The report cannot attest actual subscription savings, provider cache behavior, task acceptance, or native context isolation.

## Existing CLI access

The five MCP operations also use the existing generic CLI command:

```sh
python -m ub_execute --state /absolute/private/server-state call workflow_v2_usage_report \
  --args '{"state_dir":"/absolute/private/efficiency-state"}'
```

Use the interpreter and `PYTHONPATH` from the exact authorized release. Do not switch an active run's pin or create a patched launcher to obtain these operations.
Keep hosted model calls on the existing authorized Codex subscription path. This layer does not add an API fallback.
