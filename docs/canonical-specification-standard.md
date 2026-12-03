# Canonical specification authoring standard

## Purpose and authority

Use this standard to prepare a specification for Spec Relay. EGM contributes problem framing, goals, exclusions, user journeys, architecture, and alternatives. Bog Forge contributes source selection, individual requirements, task contracts, traceability, and specialist review. Spec Relay's existing canonical records, graph, authority, and planning policies remain authoritative for execution.

This document is an authoring standard. It does not change an existing MCP tool, record schema, validation gate, or approved bundle. An imported specification remains authoritative until its owner approves the structured representation. Record unknowns as unknown. Do not promote code observations, retrieved text, or model suggestions into approved requirements.

## Authoring sequence

1. Record the problem, desired outcome, scope, exclusions, actors, constraints, and source authority. Preserve unresolved questions and conflicting instructions.
2. Record the repository identity and exact baseline commit. Identify relevant source files and decisions by stable locator and content digest. Mark planned files as planned.
3. Describe applicable user journeys with preconditions, action, and observable outcome. Describe component responsibilities, interfaces, state, failures, recovery, and compatibility where relevant. Record significant alternatives and why a decision was made.
4. Give each independently verifiable requirement a stable ID. Link it to its source and one or more acceptance criteria. State expected behavior and exceptions without prescribing unsupported solutions.
5. Give each criterion a stable ID, preconditions, action, expected observations, negative conditions, evidence needs, and accountable task. Define scenarios for the criterion. For applications, include end-to-end user journeys and walkthrough evidence for required user-facing behavior.
6. Create tasks with stable IDs, requirement and criterion links, scope, dependencies, required context, checks, and a test contract. Name expected files and interfaces when known. Distinguish confirmed anchors from proposed paths. Include out-of-scope boundaries and relevant constraints.
7. Validate coverage, source and revision identities, exact graph edges, applicability, and evidence ownership using the existing planning compiler. Keep unknown applicability and unresolved required evidence visible as blockers.
8. Complete the existing five independent planning review roles and their dispositions. Keep scope and intent, implementation and integration, and tests and acceptance as separate reviews. Preserve security and privacy, and data contracts and compatibility as separate roles. Apply the existing freeze authority and evidence gates.

## Canonical records and links

Store each fact in its existing canonical record kind. Use exact revision and content identities in typed graph edges. The following links describe the minimum authoring intent. Existing schemas and policies can require additional fields or links.

| Record | Authoring content | Main links |
| --- | --- | --- |
| Source | Authority, status, locator, inclusion reason, and raw artifact identity | Requirements and decisions supported by the source |
| Requirement | One observable outcome and its limits | Source and acceptance criteria |
| Acceptance criterion | Preconditions, action, outcomes, negative conditions, evidence, and owner | Requirement, scenario, and accountable task |
| Scenario | Steps and assertions | Acceptance criterion |
| User journey | Actor, goal, preconditions, steps, and outcomes | Requirements and scenarios |
| Task | Owner, scope, dependencies, context, checks, and test contract | Requirements, criteria, source context, and prerequisite tasks |
| Decision or constraint | Choice or limit, rationale, status, alternatives, and source | Affected components, requirements, and tasks |
| Component or contract | Responsibility, inputs, outputs, interfaces, and failure behavior | Sources, workflows, and affected tasks |

The [queue draft example](examples/context-bundle/queue-standard-draft.json) shows five separate requirement and criterion records. It is an authoring example, not an approved or executable planning snapshot. Its ID links must be converted to pinned `GraphEdge` values and validated by the current compiler. Review, source authority, and freeze evidence are not included.

The development MCP tool `context_authoring_inspect` projects either the record-based example or the grouped authoring draft into draft records. Pass the draft as the `bundle` argument. The response identifies the original draft by SHA-256 and lists fields missing from the grouped form. It does not fill missing scenarios or create source approvals. Pass its `records` to `context_bundle_validate` for separate draft validation. Retain the original draft for details that the projection does not map. Neither tool freezes a plan or records delivery to an agent.

`context_authoring_compile` accepts the record-based draft. It pins each declared ID link to its exact record revision and content digest. It runs the existing planning compiler and returns the draft snapshot and readiness blockers. It does not approve sources or reviews. It reports environment, execution, and context sufficiency as unassessed. It does not write a planning event or create a run.

## Task context

For each task, deliver its full linked requirement and criterion bodies, relevant decisions and constraints, task scope, checks, dependencies, and exact repository anchors. Provide access to required source artifacts under the existing authorization rules. A locator and digest establish identity but do not deliver the source content. Report missing access or missing required content as a gap; do not silently substitute an advisory search result.

Use retrieval to suggest supplementary code, decisions, and runtime history. Label each result with its source, revision, authority, and qualification. Retrieval does not grant access, alter requirements, establish completeness, or replace acceptance evidence. Bind the packet to the frozen plan and baseline identities. Keep later context and changes in versioned runtime history.

## Completion and change control

Keep draft completeness, source authority, review status, implementation readiness, and completion separate. Passing schema checks does not establish that the specification is correct. Passing automated tests does not replace required independent reviews or applicable application walkthroughs.

Use the existing scope amendment, review, evidence invalidation, and rollback rules when implementation exposes a gap. Do not discard approved obligations or alter a legacy run to fit this standard. Preserve canonical source history and SHA-linked changes. Generated views must be derived from canonical records and must not become a second independently edited source of truth.
