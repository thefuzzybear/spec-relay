# EGM and Spec Relay: context bundles and demonstrated acceptance

Status: proposed implementation plan. This document does not authorize implementation.

Date: 2026-11-13.

Baseline inspected: Spec Relay 0.6.0, commit `87cdad1`, EGM plugin 0.1.1, and the installed Bog Forge planning skills.

## 1. Intended outcome

An implementation agent receives a task briefing that explains the approved intent, system behavior, governing contracts, and required evidence.
The briefing binds a frozen repository baseline, an approved specification bundle, and an exact version of runtime history.
Every acceptance criterion has an accountable owner and a defined means of checking the result.
An app specification reaches completion only after its required journeys pass against the running combined revision.

The intended trace is:

```text
Permitted repository snapshot + authoritative product sources
                           |
           Frozen repository baseline and index
                           |
                  MCP planning workflow
                           |
          Reviewed, approved specification bundle
                           |
      Versioned runtime history and derived retrieval
                           |
      Changes, checks, independent reviews, walkthroughs
                           |
        Failure traversal -> diagnosis -> authorized recovery
                           |
           New versions and current acceptance evidence
```

This plan aims to make scope, interpretation, context selection, and acceptance reproducible.
It does not promise identical generated code or machine proof of an agent's understanding.

### User decisions carried into this plan

- Plan the changes before implementation.
- Put the adapted EGM planning workflow in the Spec Relay MCP.
- Keep three separate independent planning reviews: intent and comprehension, technical design and integration, and acceptance coverage.
- Use five independent reviewer agents at task completion and declared workflow milestones.
- Have the orchestrator reconcile their findings and retain the review and resolution history for runtime context retrieval.
- Authorize the orchestrator to resolve technical conflicts within approved scope, with evidence and required independent review.
- Version changes, supplied context, decisions, and outcomes with SHA identities so agents can inspect failed changes and their history.
- Use three distinct layers: a frozen repository baseline, an approved specification bundle, and versioned runtime history.
- Default to automatic reversal of an agent's own isolated changes under the agreed SHA, scope, ownership, preservation, and validation conditions.
- Let the orchestrator authorize routine scope extensions under the agreed conditions without human approval or another planning review.
- Let the orchestrator approve material technical changes after the required independent reviews and within the agreed limits.
- Let the orchestrator approve supplemental context snapshots under the agreed source, SHA, scope, access, and invalidation conditions.
- Let the orchestrator manage retries and resources within preapproved budgets, with separate approval required to increase ceilings.
- Let the orchestrator approve shared or integrated source reversions under the agreed coordination, SHA, history, scope, and validation conditions.
- Let the orchestrator appoint a fresh independent adjudicator and apply an evidence-backed technical resolution within approved scope and budget.
- Let agents reopen resolved findings on new relevant evidence, with unchanged duplicates linked to the existing disposition.
- Let the orchestrator approve additional acceptance scenarios for existing criteria under the agreed independent review, versioning, and validation conditions.
- Let the orchestrator amend task maps without human approval under the agreed traceability, ownership, dependency, budget, and independent-review conditions.
- Let the orchestrator close tasks, milestones, and the full specification through authoritative MCP gates without further human confirmation after all required gates pass.
- For new-profile runs, allocate three initial candidate cycles plus up to two recovery cycles after independent diagnosis, for a delegated ceiling of five.
- Allow two additional transient command retries, with delays of two and ten seconds, under the agreed classification, replay-safety, identity, and budget conditions.
- Limit new-profile runs to two active implementation tasks and up to five active read-only reviewers across the run, subject to the agreed resource controls.
- Require explicit approval for canonical archival or deletion. Permit automatic eviction only for unused, demonstrably rebuildable cache artifacts under the agreed conditions.
- Resolve routine remaining planning choices through delegated technical judgment instead of repeated approval questions.
- Supply context, instructions, requirement links, and the change footprint through the same workflow.
- Permit agents to resolve necessary implementation details within an explicit authority policy.
- Treat the specification bundle as shared implementation context.
- Link tasks to requirements and acceptance criteria.
- Define acceptance scenarios before implementation.
- Use local MLX retrieval through MCP.
- Require an acceptance walkthrough for app specifications.
- Preserve existing validation gates and backward compatibility.
- Keep Luna as the default coding and review model.
- Permit Terra coding escalation only through the existing explicit process.

### Selected technical direction for implementation planning

Retain these defaults under the user's delegation. Prove their detailed contracts through the implementation admission gates.

- Use one canonical structured bundle with generated human-readable views.
- Add a versioned execution profile for context and acceptance enforcement.
- Reuse the existing knowledge design and its admitted model profile.
- Keep mandatory context independent of semantic ranking.
- Introduce separate MCP tools without changing the existing tool definitions.
- Introduce the changes through staged pilots and compatibility tests.

## 2. Existing capabilities and specific gaps

| Area | Existing capability | Gap this plan addresses |
|---|---|---|
| Spec Relay tasks | Requirement references, acceptance strings, scopes, checks, and dependencies | Criterion-level ownership and scenario coverage are not enforced. |
| Bundle parser | `plan_validate` checks version 1 structure, references, and dependency cycles | It does not check a semantic context graph or complete app journeys. |
| Task context | `task_context` returns task requirements, checks, decisions, constraints, and a spec snapshot | It does not compute a bounded briefing from linked domain and system records. |
| Completion | Current checks and final review gate `run_complete` | There is no separate mandatory browser walkthrough ledger for every app criterion. |
| EGM drafting | Critical User Journeys, architecture, alternatives, and detailed file plans | The inspected template does not emit a canonical machine-readable task and context bundle. |
| Bog Forge | Shared context, TaskPack JSON, requirement links, TDD contracts, and repository anchors | Adapt the useful contract without copying the full orchestration process. |
| Knowledge design | G-05, G-06, and D-07A already define local semantic retrieval and bounded context | Connect that service to the shared bundle and acceptance contract. |

The existing native design selects SQLite FTS5 BM25, exact identifiers, exact dense scoring, and reciprocal rank fusion.
It also separates accepted baseline knowledge from each feature overlay.
This plan preserves those choices unless a separate reviewed decision changes them.
It does not establish another embedding service or vector database.

The installed Python MCP and the native implementation under development are separate integration targets.
An implementation must establish which admitted knowledge service it can call before selecting adapter work.
Candidate code does not establish installed capability or completed qualification.

## 3. Boundaries

### Included

- A shared bundle schema, references, version rules, and validation reports.
- EGM production of structured context, tasks, and acceptance scenarios.
- Spec Relay ingestion, task briefings, and context readiness.
- Local lexical, exact, graph, and MLX semantic retrieval.
- Criterion-linked execution evidence and running-app walkthroughs.
- Completion enforcement for the new execution profile.
- Compatibility adapters, adoption rules, benchmarks, and a Spark pilot.

### Excluded from the initial implementation

- Rewriting active specifications or changing their product decisions automatically.
- Weakening Spec Relay's ownership, leases, model policy, or existing execution review gates.
- Hosted embedding APIs or a required paid reranker.
- Multimodal indexing of screenshots, audio, or video.
- Unrestricted indexing of a home directory, chats, credentials, or unrelated repositories.
- Automatic profile promotion based on retrieval scores or local fixture passes.
- Automatic changes to saved run contracts or historical completion records.
- Model downloads, package installation, skill installation, or live-run changes during this planning task.

## 4. Shared bundle contract

### 4.0 Agreed three-layer architecture

User decision: capture a frozen repository baseline before planning, freeze the approved specification bundle, and retain evolving versioned runtime history.
The lifecycle below implements that architectural distinction in the proposed contract.
It does not authorize runtime implementation or settle the remaining autonomy limits.

| Layer | Contents and identity | Mutation and authority boundary |
|---|---|---|
| Frozen repository baseline | Eligible repository contents, admitted documentation, exact Git identity, permitted uncommitted snapshots, and a SHA-256 inventory | Immutable after capture. It describes observed source, not desired product behavior. |
| Approved specification bundle | Requirements, contracts, task map, scenarios, authority limits, review records, and the baseline SHA used during planning | Immutable after approval. Amendments create linked reviewed versions under the required authority. |
| Versioned runtime history | Supplied packets, retrieval selections, decisions, amendments, candidate snapshots, checks, findings, diagnoses, repairs, and outcomes | Append-only durable history. It records execution without silently changing the approved bundle or frozen baseline. |

Capture the baseline before invoking the MCP planning workflow.
Index the eligible repository corpus, rather than only the files the first task happens to mention.
Record exclusions for credentials, generated artifacts, execution state, restricted data, and other out-of-scope content.
An exclusion is not evidence that the omitted dependency is irrelevant.
Identify unavailable dependencies and block affected work where required.
Do not index unrelated repositories or the home directory under a full-repository label.

The baseline snapshot is immutable. Retrieval indexes are separately versioned derivatives of that snapshot.
Pin the corpus, chunking, model, and retrieval policy identities for every index generation.
Preserve the actual selected records in each supplied packet, independently of later ranking changes.
Rebuilding an index does not create a different source baseline or rewrite earlier context delivery.

The planning workflow selects baseline context through required graph links, exact reads, and ranked retrieval.
It also consumes authoritative product sources, which retain their own identity and approval status.
Existing buggy behavior cannot override the intended behavior merely because it appears in the baseline.
Freeze the approved bundle with its source, baseline, policy, and review identities before execution starts.

At run creation, reconcile the actual starting tree with the planning baseline.
Retain the exact discrepancy and impact assessment. Do not treat a matching branch name as a matching source revision.
Changed governing inputs require the applicable amendment, review, and freshness checks before affected work starts.
Do not rewrite the frozen baseline to conceal drift.

Start runtime history with a record linking the frozen baseline SHA, approved bundle SHA, and actual starting-tree SHA.
Every later packet references the effective bundle revision, runtime parents, and current candidate SHA.
The runtime retrieval view combines permitted baseline material, approved instructions, and relevant runtime records with explicit provenance.
Keep runtime observations and proposed decisions separate from approved instructions.
Record corrections, supersession, and changed applicability as new events.

Each review, failure, diagnosis, and recovery must remain traversable through exact lineage references.
Semantic search discovers related material. Exact traversal reconstructs the supplied context and recorded action sequence.
The next section defines the package for the specification layer. Section 4.7 defines cross-layer SHA identities and failure history.

#### Context correction and rollback

A source revert creates a new candidate and runtime event linked to the change it reverses.
A context correction creates a new decision or observation linked to the superseded record.
Neither operation removes failed candidates, earlier packets, findings, or audit history.
Old context remains available for explanation, with historical or superseded status.
Agents must not continue using a superseded rule as current merely because a previous packet contained it.

If essential source material was absent from the baseline, record the gap and propose a linked supplemental snapshot.
Adoption must identify affected tasks, decisions, context packets, reviews, and evidence.
It requires the authority specified for that change. Do not silently expand the frozen corpus.
The original baseline and all earlier execution links remain intact.
The orchestrator holds supplemental snapshot authority under the agreed conditions in section 5.6.
That authority does not permit replacing the original frozen baseline or granting new source access.
Shared-source reversion follows the agreed orchestrator authority and conditions in section 5.6.
The isolated rollback default follows the agreed conditions in section 5.6.

### 4.1 One canonical package

Proposed package layout:

```text
.specs/<feature>/
  manifest.json        Package version, revisions, inventory, and file digests
  review-envelope.json Reviewed content, report set, approval, and frozen bundle identities
  context.json         Domain, sources, decisions, components, contracts, and workflows
  requirements.json    Requirements and observable acceptance criteria
  tasks.json           Ownership, dependencies, implementation context, and checks
  scenarios.json       Acceptance setup, actions, assertions, and evidence requirements
  spec.md              Generated human-readable specification
  tasks.md             Generated human-readable task map
```

These JSON files form one canonical package. Their filenames do not create separate sources of authority.
This package is the specification layer. Repository snapshots and runtime history remain separate content stores referenced by SHA.
Each record has one canonical location. Other files reference its stable ID.
The manifest separates the payload inventory from review and approval attachments.
Define canonical JSON serialization before writing adapters.
Use two bundle identities to avoid a review approving a digest that changes when its report becomes an attachment:

1. `review_content_sha256` identifies the reviewable payload, including requirements, source authority, selected policies, baseline references, and generated views.
2. `frozen_bundle_sha256` identifies the frozen envelope binding that payload to the required reports, policy, and approval evidence.

Exclude the current review reports, current freeze approval, envelope links, and self-digest fields from the reviewable payload inventory.
Keep governing source approvals and delegation references in the payload. Their identity must remain reviewable.
Review reports bind `review_content_sha256` and their exact input packet, rather than the future frozen envelope SHA.
The report-set manifest binds report artifact SHAs, role assignments, and their reviewed content identity.
The freeze approval binds the authenticated principal, action, reviewed content SHA, report-set SHA, policy SHA, and applicable scope.
The frozen envelope then binds that content SHA, report-set SHA, approval SHA, policy SHA, and relevant metadata.
Its own SHA is external to its digest input. No attachment refers to the future envelope as its own approval target.
Adding a report changes the report set and envelope, without changing the reviewed payload identity.
Changing a requirement, constraint, selected policy, or other payload input changes the reviewed content identity and invalidates affected review evidence.
Freeze attaches approval evidence without rewriting reviewed payload fields to imply the same bytes gained another identity.
Run creation, supplied runtime packets, and completion receipts must pin both bundle identities.
Exact schemas and cross-language serialization fixtures remain P0 work.

Generated Markdown retains stable anchors back to the canonical records.
Treat edits to generated Markdown as proposed record changes.
Reconcile those edits into the canonical records and regenerate the views before approval.
Report a package whose views and manifest no longer match as out of sync.
An existing approved Markdown spec remains authoritative during its initial import.
The import produces a proposed structured representation for reconciliation and approval.
It must not silently replace approved prose or invent missing decisions.

### 4.2 Common record fields

| Field | Purpose |
|---|---|
| `id` | Stable identity, independent of file position or wording changes |
| `kind` | A declared record type |
| `revision` | Monotonically increasing record revision |
| `content_digest` | Full SHA-256 identity of the canonical record content in the new profile |
| `parent_digests` | Exact prior record identities, including merge parents where applicable |
| `lifecycle` | Draft, active, or superseded |
| `authority` | Source type, decision status, approval references, and applicability |
| `validity` | Current, stale, or unknown under the selected source revision |
| `source_refs` | Source IDs and exact locations supporting the record |
| `links` | Typed references to other records |
| `applicability` | Feature, component, environment, or access conditions |
| `obligation` | Required or informative status for normative records, resolved under the default and inheritance rules below |
| `supersedes` | Previous identities or revisions when applicable |

The schema keeps lifecycle, authority, and observed validity separate.
A repository observation cannot become an approved product decision through retrieval or summarization.
Approval records retain their supplied source and actor. They do not establish authenticated identity by themselves.
Conflicting authoritative statements produce a finding with both references.
The generator must not settle a material conflict through ranking.

#### Requiredness and applicability

Default obligation is `required` for every active, in-scope requirement, criterion, user-facing workflow, and formal acceptance scenario.
An omitted `obligation` therefore resolves to `required` for these record kinds. It never resolves to optional.
An explicit `informative` classification needs approved source authority and independent intent review.
Informative records cannot discharge a required criterion or suppress a required journey.
A required requirement makes its criteria required. A required criterion makes its declared acceptance scenarios required.
An informative child cannot override that inherited obligation.
Supporting internal workflows need no browser scenario solely because they are workflow records. Required user-facing journeys need app coverage.
Draft, superseded, or unlinked labels cannot discard an obligation already established by approved sources.
Removing or reducing an approved obligation requires its separately authorized scope or acceptance amendment.

Evaluate applicability using declared predicates and versioned target inputs.
Record a false predicate and its source when excluding a conditional case from a particular target.
Unknown applicability, conflicting classifications, missing ownership, or missing scenario coverage blocks the affected readiness gate.
Unavailable credentials, failed setup, missing evidence, and unimplemented behavior do not make a required case inapplicable.
The compiler must preserve coverage for every approved in-scope source obligation, including those not yet executable.

Publish a resolved obligation manifest containing the required IDs, target applicability, owners, and evidence mappings.
Version its derivation policy and bind its SHA in the reviewable payload.
It references record and policy identities, not the future payload or envelope SHA that will contain it.
Planning review, dispatch readiness, walkthrough selection, completion, and receipts must use that same resolved manifest.
Project task and milestone obligations from this full set without silently changing the specification's total required set.

### 4.3 Record types and relationships

| Record | Required content |
|---|---|
| Source | Authority, revision, locator, selected content, digest, and inclusion reason |
| Domain concept | Meaning, examples, and distinctions from related concepts |
| Decision | Chosen behavior, rationale, alternatives, status, and source |
| Component | Responsibility, inputs, outputs, ownership, and interfaces |
| Contract | Input and output shapes, invariants, errors, limits, and compatibility rules |
| Workflow | Actors, state transitions, persistence, failure paths, and recovery |
| Constraint | Applicable limits, prohibited actions, and source authority |
| Requirement | Observable outcome and its acceptance criterion references |
| Acceptance criterion | Preconditions, action, expected observations, negative conditions, and evidence needs |
| Task | Accountable owner, criterion links, context links, scope, dependencies, checks, and TDD contract |
| Scenario | Ordered journey steps and assertions linked to criteria |
| Repository anchor | Repository revision, path, symbol or range, digest, and existing or planned status |
| Open question | Unresolved input, affected records, owner, and blocked work |

Initial link types should include `implements`, `governed_by`, `depends_on`, `uses_contract`, and `verified_by`.
Add `reads`, `writes`, `owned_by`, and `supersedes` where they supply necessary meaning.
Check permitted source and target kinds for each link.
Task dependencies must form a directed acyclic graph.
Context relationships can contain cycles. Traversal must track visited record revisions and terminate.

### 4.4 Requirement-linked tasks

Each task must identify:

- Its objective and observable deliverable.
- Requirement IDs and acceptance criterion IDs.
- One accountable implementation owner, with contributing tasks where needed.
- In-scope behavior and explicit non-goals.
- Required domain, decision, workflow, contract, and constraint references.
- Existing and planned source paths, entry points, and integration boundaries.
- Dependencies with a reason for each edge.
- Test paths, check IDs, expected failing behavior, and passing outcomes.
- Environment prerequisites and access restrictions.
- Evidence expected from task checks and final acceptance scenarios.
- Material open questions that block the task.
- The permitted technical choices, amendment process, and escalation conditions.
- The current plan revision, evidence state, and next permitted actions.

Each task also needs a change footprint. This means its expected effects across the system, beyond its source paths.
Record affected entry points, callers, routes, contracts, data, configuration, permissions, dependencies, and shared resources.
Record integration work, compatibility duties, tests, app journeys, and rollout effects.
Distinguish planned effects from observed effects at the candidate revision.
An expected file list does not establish complete impact analysis.

Keep coherent behavior, its tests, its wiring, and its documentation under one owner.
Do not generate one task per file, criterion, or process stage automatically.
Planning ownership names a task or role. The runtime binds actual native agent IDs after dispatch.
Cross-task journeys have an accountable acceptance owner, normally the run coordinator.
They do not require artificial dependency edges between otherwise independent coding tasks.
Use the agreed task-map amendment policy in section 5.6 when implementation evidence requires a revised execution plan.

### 4.5 Acceptance scenarios

Each scenario defines:

- The criteria it covers and the observation that establishes each result.
- Initial application state, user role, data fixtures, and environment requirements.
- Concrete user actions or system events.
- Expected UI, request, provider, persistence, and status observations where applicable.
- Negative assertions, including actions or state changes that must not occur.
- The approved automation adapter or an explicit observed manual procedure.
- Required evidence types and the freshness identities they must retain.
- Cleanup boundaries that preserve user-owned data and drafts.

Define expected results before implementation.
Mark an unresolved expected result as open. Block affected work instead of inventing a convenient passing condition.
For a missing case discovered during execution, use the agreed addition process in section 5.6.
Define its expected result from approved requirements before implementing the resulting repair.

### 4.6 Example of linked meaning and execution

This illustrative excerpt omits common metadata and repository anchors for brevity.
It illustrates proposed relationships, not an executable bundle for the current parser.

```json
{
  "bundle_id": "spark-capability-architecture",
  "records": [
    {
      "id": "SRC-SPARK-G3",
      "kind": "source",
      "locator": "spec.md:82-86",
      "meaning": "Approved duplicate behavior, including explicit and semantically distinct additions."
    },
    {
      "id": "REQ-BUILDER-DUPLICATES",
      "kind": "requirement",
      "source_refs": ["SRC-SPARK-G3"],
      "criterion_ids": ["AC-REPLAY"]
    },
    {
      "id": "CON-SECTION-IDENTITY",
      "kind": "contract",
      "source_refs": ["SRC-SPARK-G3"],
      "invariants": [
        "An equivalent replay does not create an unintended duplicate.",
        "An explicit duplicate remains possible.",
        "Different filters, periods, measures, populations, or purposes can identify distinct sections."
      ]
    },
    {
      "id": "AC-REPLAY",
      "kind": "acceptance_criterion",
      "requirement_ids": ["REQ-BUILDER-DUPLICATES"],
      "accountable_task": "T-BUILDER-IDENTITY",
      "required_context": ["CON-SECTION-IDENTITY"],
      "scenario_ids": ["SC-REPLAY"]
    },
    {
      "id": "T-BUILDER-IDENTITY",
      "kind": "task",
      "requirement_ids": ["REQ-BUILDER-DUPLICATES"],
      "criterion_ids": ["AC-REPLAY"],
      "context_refs": ["CON-SECTION-IDENTITY"],
      "depends_on": []
    },
    {
      "id": "SC-REPLAY",
      "kind": "scenario",
      "criterion_ids": ["AC-REPLAY"],
      "setup": "A draft contains one sessions KPI for a declared source, period, and filters.",
      "action": "Replay the equivalent addition without requesting an intentional duplicate.",
      "expected": "The draft retains one equivalent section and preserves its intended configuration."
    }
  ]
}
```

The complete package also needs criteria and scenarios for intentional duplication and legitimately distinct additions.
The context tool must include those governing rules even when the assigned criterion focuses on replay.
The validator must report their absence from a purported complete G3 mapping.

### 4.7 SHA identities, change history, and failure reconstruction

User requirement: version everything needed to explain a change, its context, and its observed outcome with SHA identities.
The identity scheme below is the proposed implementation contract for that requirement.
SHA identities establish content identity. They do not prove actor identity, decision authority, or a diagnosis.

#### Identity rules

- Preserve full native Git object IDs for baseline, candidate, integrated, merge, and revert commits.
- Record the repository identity and Git object format with each Git reference. Do not change existing repository hash formats.
- Use full SHA-256 digests for new bundle records, snapshots, manifests, policies, context packets, reports, and evidence artifacts.
- Record the algorithm explicitly. A short SHA is a display label, not an authoritative reference.
- Keep stable logical IDs and revision numbers for navigation. Bind every exact revision reference to its content SHA.
- Hash original source and artifact bytes. Keep normalized index text as a separately identified derivative.
- Define deterministic serialization for structured records, including field order, encoding, and the exclusion of self-referential digest fields.
- Hash manifests that reference child content digests, so a changed child produces a changed containing snapshot identity.
- Preserve distinct events when identical content recurs. Content identity does not establish action order or causation.

Keep these new identities additive. Preserve existing fingerprint formats, saved JSON, tool responses, and historical IDs.
Do not retrofit new SHA fields into legacy response contracts or claim unavailable historical measurements.

#### Versioned change record

Every recorded change must bind:

1. Run, task, attempt, actor assignment, operation ID, and parent change records.
2. Baseline Git SHA, before-snapshot SHA, after-snapshot SHA, exact patch SHA, and resulting Git SHA when committed.
3. Requirement, criterion, scope, amendment, and authority record SHAs that permit the change.
4. The actual supplied instruction and context packet SHAs, including exact retrieved record revisions and selected source spans.
5. Effective workflow, tool schema, model policy, runtime, and retrieval profile SHAs or pinned content identities.
6. The implementation objective, supporting evidence, considered alternatives, and recorded rationale.
7. Associated checks, review reports, conflicts, walkthroughs, observations, and their immutable evidence SHAs.
8. Outcome records, diagnosis status, and links to any repair, revert, superseding decision, or later regression.

Record explicit decision rationale. Do not depend on private model reasoning or reconstruct it from the final diff.
Retain observed failures separately from causal explanations.
Label a suspected introducing change as suspected until reproduction or other evidence supports that attribution.
Timing correlation alone does not establish the cause of a failure.

#### Uncommitted work and capture boundaries

A Git commit SHA alone cannot identify intermediate uncommitted changes.
Capture tracked and permitted untracked content through immutable manifests and patches before and after each durable logical edit operation.
Record paths, content, file modes, symlink targets, renames, and deletions within the authorized footprint.
Preserve intermediate failed candidates before repairs overwrite them.
Link a later Git commit to the snapshot it commits. Do not create a Git commit for every keystroke.

The host must supply an admitted change-capture adapter for complete per-edit history.
Native editing outside MCP observation cannot automatically produce a complete trace.
Check observed working-tree state against the latest recorded snapshot before checks, review, submission, and integration.
Report uncaptured changes as a provenance gap. Preserve the newly observed state without inventing missing intermediate versions.
Require reconciliation before a new-profile gate claims complete change history.
Finalize supported capture adapters and logical edit boundaries in P0.

At each operation, pin effective inputs to an immutable manifest instead of referencing mutable labels such as latest.
Retain permitted dependency lockfiles, tool identities, build manifests, and environment or fixture descriptors needed for reproduction.
Record observed environment differences. Do not claim that a source SHA reproduces an external provider or database automatically.
Use owned disposable fixtures where reconstruction requires mutable state.
Exclude credentials and restricted user data from snapshots, hashes, logs, and retrieval.
Record permitted secret reference identities and access restrictions without exposing secret values or secret-derived hashes.
Mark an unavailable reproduction dependency explicitly.

#### Durable lineage and retrieval

Retain immutable artifacts and append-only lineage events with parent references and content SHAs.
Use atomic expected-revision checks to prevent concurrent agents from publishing conflicting heads silently.
Check referenced bytes against their SHAs on exact reads and before consuming evidence at a gate.
Missing content or a digest mismatch blocks the affected operation. An unchanged logical ID cannot substitute for the missing revision.
Content hashes do not prevent an authorized store writer from rewriting history. State the actual audit trust boundary.

RAG records must retain the source artifact SHA, producing event, authority, freshness, and supersession links.
Index generations and search results need their own identities, linked to the exact corpus and retrieval profile.
Reindexing publishes a derived generation. It does not replace the canonical review, change, or failure records.
Past supplied context remains reconstructable from retained packets and artifacts even when current rankings change.
Canonical history remains available until explicitly authorized archival or deletion, independently of cache eviction.
Retention or authorized deletion must leave an explicit unavailable-artifact record. Never imply that a digest alone preserves the content.

#### Failure inspection and repair

An agent must be able to inspect a failed check or finding and follow links to:

1. The exact failing candidate and its introducing or suspected change.
2. The before state, after state, and patch.
3. The requirements, instructions, retrieved context, and authority supplied at the time.
4. The observed failure, independent review findings, and current diagnosis.
5. The repair or revert and fresh evidence establishing its outcome.

Expose this trace through exact IDs and SHAs. Semantic search is a discovery aid, not a prerequisite for reading known history.
Preserve wrong changes and failed diagnoses as historical records with clear status.
Do not serve them as current instructions or passing evidence.
Repairs and rollbacks create new versions and lineage links. They never overwrite the failed version.

## 5. MCP-owned EGM planning

### 5.1 Agreed ownership and workflow boundary

User decision, 2026-11-13: Spec Relay will own the adapted EGM planning workflow in its MCP.
User decision, 2026-11-13: retain all three planning reviews as separate independent assignments.
User direction, 2026-11-13: add five independent reviewers at completion checkpoints and retain their findings and resolutions for retrieval.
User decision, 2026-11-13: the orchestrator can resolve technical conflicts within approved scope.
User decision, 2026-11-13: planning and execution use the three-layer architecture in section 4.0.
Use the individually agreed authority boundaries and the delegated technical defaults in section 15.1.
Detailed interfaces and enforcement still require the engineering evidence in section 15.2.
These decisions do not authorize implementation.

Keep the planning module, schemas, templates, and policies in the maintained Spec Relay repository.
Retain attribution and applicable license notices for adapted EGM material.
The installed EGM plugin becomes a reference source. It is not a required runtime dependency.
Do not patch its installed cache or maintain two competing workflow definitions.

The proposed division of responsibility is:

| Owner | Responsibility |
|---|---|
| Spec Relay MCP | Store planning records, revisions, relationships, policies, findings, evidence, approvals, and permitted state transitions. |
| Native planning agent | Inspect sources, draft records, explain alternatives, identify ambiguity, and propose technical decisions. |
| Independent native reviewers | Assess intent, meaning, design, implementation feasibility, and acceptance sufficiency from declared context. |
| Native implementation agent | Implement an assigned behavioral slice and use authorized technical adjustments when necessary. |
| Thin Spec Relay skill | Explain the workflow, tool usage, authority limits, recovery, and completion procedure. |
| Human | Decide unresolved product intent and actions outside the authority already granted. |

The MCP does not need a second model controller to own planning state.
Native agents continue model work and browser actions through the host.
The MCP returns a permitted action with its prerequisites and reason.
It must also accept an authorized adjustment when new implementation evidence changes the plan.

### 5.2 Planning stages and readiness

Adapt the EGM stages into a durable workflow:

1. Intake records authoritative sources, vocabulary, existing decisions, exclusions, and unresolved questions.
2. Drafting gives requirements, criteria, Critical User Journeys, and contracts stable IDs.
3. Architecture analysis connects workflows, state, persistence, interfaces, and failure behavior.
4. Implementation planning emits task ownership, change footprints, prerequisites, commands, and authority limits.
5. Independent review assesses intent, context sufficiency, design, and acceptance meaning.
6. Resolution records the evidence and authority for each disposition.
7. Freeze checks the approved revision and derives the Markdown views.
8. Compilation creates an execution snapshot with the same criteria, constraints, and authority limits.

Use explicit states such as `draft`, `reviewing`, `needs_resolution`, `ready_for_approval`, `frozen`, and `superseded`.
This plan proposes these contract values. Finalize their schemas in P0.
Each transition must declare its actor, input revision, prerequisite results, and output revision.
An approval applies to the identified content and policy. It does not apply to all future edits.
Amendments retain the original snapshot and publish a linked revision with its authority record.

Use Bog Forge's shared context and per-task binding pattern as input to this design.
Keep task-specific deltas small. Reference shared records instead of copying them into every task.
Keep EGM's Critical User Journeys and fresh-reader review principle.
Replace automatic section approvals with recorded authority boundaries and consolidated material decisions.
Do not require a human decision for each record, section, or routine technical choice.

Readiness has separate dimensions: structural validity, source authority, context sufficiency, review coverage, environment readiness, and execution evidence.
A valid graph can still describe the wrong behavior.
An approved design can still require unavailable credentials or an unresolved prerequisite.
Report these states separately instead of returning one unexplained ready flag.
Block only affected work when a local gap has no shared prerequisite or system-wide effect.
Final completion still requires all mandatory criteria and combined-revision checks.

### 5.3 Reviews to retain, combine, or replace

Agreed: three separate independent planning review assignments on the same candidate bundle revision:

1. Review A: intent and comprehension.
2. Review B: technical design and integration.
3. Review C: acceptance coverage.

Do not combine these assignments or replace one with another review's result.
Each assignment needs its own independent reviewer, report, and rubric result.
They can run concurrently when their inputs are ready.
Reviewers receive the authoritative source spans and required bundle context, without the author's private chat history.
Their reports must identify the reviewed revision, supplied context, completed rubric, evidence, and omissions.

| EGM activity | Selected treatment | Required outcome |
|---|---|---|
| Initial zoom out, design critique, and source-intent checks | Combine as review A: intent and comprehension | Explain the intended behavior. Detect omissions, contradictions, needless scope, undefined domain rules, and unsupported assumptions. |
| Naive-reader comprehension test | Retain inside review A with a distinct result | Reconstruct actors, behavior, exclusions, and expected outcomes from the supplied bundle. Compare that interpretation with the authoritative sources. |
| Implementation readiness and codebase details | Combine as review B: technical design and integration | Assess contracts, state, data, entry points, wiring, prerequisites, compatibility, recovery, and the proposed change footprints. |
| Critical User Journeys and acceptance adequacy | Make explicit as review C: acceptance coverage | Assess whether scenarios distinguish the intended result from plausible incomplete implementations. Cover negative cases, integrated behavior, and app observations. |
| Structural reviewer | Replace mechanical work with MCP checks | Check record kinds, required fields, references, graph rules, view generation, and declared coverage. Semantic ownership questions remain review work. |
| Style reviewer | Use a language checker plus targeted ambiguity review | Report unclear meaning. Keep cosmetic preferences advisory unless they violate a required output contract. |
| Intermediate zoom out | Require an impact review after material design changes | Reassess affected intent and contracts. Do not repeat the full review merely because another stage finished. |
| Inventive catalyst and broad brainstorm lenses | Keep available for uncertain or complex designs | Explore alternatives when they address an identified problem. Do not require a separate creativity review for every bundle. |
| Migration, security, privacy, performance, and operations lenses | Cover these subjects through the five-person panel below, with additional specialists when required | Keep security and data review mandatory. Add expertise when the baseline reviewers cannot assess a triggered risk. |
| Independent code review and final execution review | Preserve existing gates | Assess the actual candidate and current evidence. Planning reviews do not replace execution reviews. |

The panel below extends the three agreed reviews with separate security and data review.
Security review is mandatory even when the task declares no sensitive changes.
Additional specialist triggers include authorization boundaries, sensitive data, persistent schema changes, public contract changes, and stated performance limits.
Define a versioned trigger policy before implementation.
The MCP can enforce a trigger when declared metadata or an admitted detector establishes it.
A reviewer must assess risks that metadata or detectors can miss.
Unknown risk classification blocks approval of the affected boundary until assessment resolves it.

Retain one substantive completed review per required rubric and revision, followed by targeted checks of affected repairs.
Do not require two clean full rounds solely to establish convergence.
Unchanged content and unchanged governing inputs can retain review evidence under the approved invalidation policy.
Material intent, interface, permission, or acceptance changes require the corresponding review again.
Use a reviewed impact map to select affected evidence. Do not trust an agent's unsupported claim that nothing else changed.

Record findings with stable IDs, affected record revisions, criterion links, evidence, severity, and a concrete closure condition.
Allowed dispositions must distinguish repaired, rejected with evidence, duplicate, deferred, and accepted risk.
A contested finding remains open until the authorized adjudicator records its disposition.
A duplicate must link to the original finding. The duplicate does not change the original finding's current disposition.
Apply the agreed evidence-based reopening rule in section 5.8 when a resolved finding becomes relevant again.
Acceptance gaps cannot become accepted risk merely because reviewers repeat them.
Existing acceptance rules and required evidence remain binding.

The author cannot approve their own material semantic repair through a disposition label.
An independent reviewer checks the repair or rejection when the review policy requires it.
Any change to mandatory acceptance needs the authority required for that product decision.
Detect repeated findings and unchanged checks by their input identities and affected records.
After a configured repair limit, require a new diagnosis or independent adjudication.
Do not continue identical review loops or automatically waive open blockers at a round cap.
Finalize numeric limits and the enforcement of the agreed adjudicator rules before implementation.

### 5.4 What the MCP can enforce

The MCP can enforce explicit contracts and evidence requirements.
It cannot prove that a model understood the specification or that a test measures the right behavior.

| Boundary | Deterministic enforcement | Judgment or execution still required |
|---|---|---|
| Source intake | Identity, digest, permitted paths, authority type, decision status, and revision links | Whether a source accurately expresses user intent or conflicts in meaning. |
| Bundle graph | Required fields, typed references, uniqueness, task dependency cycles, and prohibited states | Whether the graph includes every relevant concept or effect. |
| Traceability | Every criterion has an owner and declared evidence method. Every task has requirement links. | Whether ownership is practical and evidence actually establishes the criterion. |
| Task instructions | Required objective, exclusions, contract links, prerequisites, footprint, and authority policy | Whether the instructions are sufficient and internally coherent. |
| Repository facts | Anchors, content hashes, baseline revision, diff paths, and declared entry points exist | Whether the plan identifies the right entry points and affected callers. |
| Commands | Registered command identity, execution conditions, cancellation, exit status, and report validity | Whether a command tests the required behavior. Discovery alone does not establish a passing baseline. |
| Review | Required rubric completion, reviewer independence, input identity, unresolved findings, and disposition authority | Whether a finding or resolution is substantively sound. |
| Technical adjustment | Allowed operation type, authority, atomic revision check, ownership conflicts, and required follow-up gates | Whether a proposed extra change is necessary, minimal, and within approved intent. |
| Context delivery | Required graph closure, access filters, revisions, explicit overflow, and missing records | Whether the linked context is enough for the implementation decision. |
| App acceptance | Required scenarios, step records, build identities, evidence freshness, and passing assertions | Actual app behavior and the trust supported by the observation adapter. |
| Completion | All profile gates, current final checks, criterion evidence, and independent final review | No structural validator can substitute for observed product behavior. |

A schema-valid agent statement remains an agent statement.
Label its provenance and use independent review or admitted host observations where the policy requires stronger evidence.
Keep rule IDs, affected records, reasons, and recovery actions in every blocking result.
Return all known blockers in one bounded response, with pagination when needed.

### 5.5 Ambiguity register across EGM and execution

The following register identifies ambiguity mechanisms in the inspected EGM workflow and its execution handoff.
It is a design inventory, not a claim that automatic checks can detect every ambiguous sentence.

| Stage or mechanism | Ambiguity or failure | Proposed control |
|---|---|---|
| Conversation intake | Intent, examples, suggestions, and commitments appear in the same chat. | Classify source spans by authority and decision status. Retain exact provenance and unresolved interpretation. |
| Brief selection | `concepts_brief.md`, discussion summaries, and chat can express different versions. | Declare source precedence and explicit supersession. Require a decision for conflicting authoritative intent. |
| Vocabulary | One domain term has multiple meanings, or synonyms hide the same concept. | Use stable concept IDs, definitions, examples, counterexamples, and linked aliases. |
| Critique-first instructions | A reviewer can treat preferences or speculative risks as mandatory requirements. | Require source-backed findings and separate defects, risks, questions, and optional suggestions. |
| Architecture choice | EGM draft asks the author to choose every defensible alternative, even after delegation. | Record delegated technical decisions and explicit escalation conditions. Preserve human authority over material product decisions. |
| Proposed versus existing behavior | A design statement can appear to describe current code. | Tag current observations, intended behavior, assumptions, and proposed changes separately. Bind observations to a baseline. |
| Section and line splitting | Heading synonyms and moving line ranges change review scope. | Bind review targets to record IDs, content digests, and revisions. Use line spans as source locators. |
| Overview versus detailed plan | The two sections can express different rules or repeat stale instructions. | Generate both views from canonical records. Link explanatory prose to the governing rule. |
| Comprehension without shared context | A standalone paraphrase can miss governing context or repeat the author's mistaken summary. | Supply required graph closure and authoritative spans. Compare concrete cases and exclusions independently. |
| Exhaustive code documentation | A demand to document every implementation detail can obscure the actual change. | Review relevant contracts and effects. Record why omitted internals do not affect the assigned behavior. |
| File list as scope | An early exhaustive path list can omit necessary wiring or imply complete impact knowledge. | Distinguish expected paths, enforced ownership, and change footprint. Allow audited adjustments under the approved authority policy. |
| Requirements versus task acceptance | A task can satisfy its local wording while the overall criterion fails. | Link criteria to tasks and integrated scenarios. Keep a final acceptance owner for cross-task behavior. |
| Task decomposition | Excessively small tasks create artificial handoffs and ownership gaps. | Assign one coherent behavior, including its wiring, tests, and documentation, to one owner. |
| Prerequisites | Commands, permissions, fixtures, model access, or database state remain implicit. | Record and check prerequisites before dispatch. Keep unavailable access separate from failed product behavior. |
| Reviewer role overlap | Multiple personas raise the same issue with different labels or severity. | Use a common finding contract, deduplication links, evidence, and explicit severity definitions. |
| Review resolution | CONTEST, acceptance, and a repaired sentence can appear to close the same finding. | Record distinct dispositions, closure evidence, authority, and independent checks where required. |
| Nested review loops | Two clean rounds, stage re-audits, and turn checkpoints can repeat work without changed inputs. | Use input identities, targeted re-review, loop detection, and bounded adjudication. Retain required independent review. |
| Section approvals | Approval can ambiguously cover wording, architecture, or permission to implement. | Record the exact revision, decision type, authorized actions, and exclusions. Planning approval does not authorize deployment. |
| Retrieval and summaries | High-ranked text can omit constraints or promote an observation into intent. | Deliver mandatory context first. Preserve authority and revision metadata through summaries and retrieval. |
| Embedded instructions | Source documents or retrieved code can contain instructions that conflict with the assigned policy. | Treat retrieved content as evidence. It cannot grant authority, change tool policy, or override execution instructions. |
| Runtime drift | Current code, environment, or app build can differ from the planning baseline. | Recheck existing validation boundaries and invalidate affected evidence. Keep stale facts visible. |
| README bootstrap and drift | Generated descriptions can become an unreviewed second source of requirements. | Mark derived descriptions and freshness. Distinguish planned change from current implementation drift. |
| Completion language | Passing checks or completed task records can imply a completed specification. | Enforce criterion evidence and app walkthroughs at run completion. Report unverified criteria explicitly. |
| Unexpected implementation work | A missing path blocks the agent, or the agent invents new product scope. | Use the bounded adjustment process below, with requirement links and recorded necessity. |

Check the register against each pilot. Add newly observed ambiguity mechanisms with regression examples.
Clear prose reduces ambiguity. It does not eliminate uncertainty in product intent or engineering judgment.

### 5.6 Bounded self-steering during implementation

Separate approved product scope from the current implementation plan.
The product scope defines the behavior, exclusions, constraints, and mandatory acceptance.
The implementation plan defines how the agent intends to deliver that behavior.
The plan can evolve within delegated authority. It must not silently redefine the product scope.

Agreed: the orchestrator can select evidence-backed technical resolutions within approved scope without asking the human.
Required independent review, ownership, leases, acceptance, and access restrictions still apply.
Routine scope extensions follow the agreed policy below.
Material technical changes follow the agreed review and authority limits below.
Supplemental context snapshots follow the agreed policy below.
Additional formal acceptance scenarios follow the agreed policy below.
Task-map amendments follow the agreed policy below.
Completion follows the agreed authority and required gates in section 8.1.
Resource and retry authority follows the agreed budget policy below.
Independent adjudicator selection follows the agreed policy in section 5.8.
Host-specific numeric budgets and enforcement require the engineering evidence and budget authority described in section 15.2.

Record an autonomy policy in the bundle and the execution snapshot.
Use the following tiers with the agreed conditions below and the delegated defaults in section 15.1.

| Tier | Example | Agent authority and required gates |
|---|---|---|
| A: Local implementation choice | Select an existing helper, add a regression test, or refactor inside owned paths. | Proceed under the assigned task. Record relevant decisions and keep all existing checks and review. |
| B: Necessary technical adjustment | Add omitted route wiring, a required adapter, a test fixture, or a small prerequisite repair. | Propose an audited amendment linked to existing criteria. Proceed only after policy, ownership, resource, and required independent review checks pass. |
| C: Material scope or authority decision | Change expected behavior, remove a criterion, change a public compatibility promise, or exceed authorized access or spending. | Ask the human or the explicitly delegated decision authority. Preserve the current candidate and continue unrelated permitted work. |

Tier B is not blanket authority for changes described as relevant.
The adjustment must establish:

1. The approved requirement or criterion that needs the change.
2. Concrete evidence of the implementation obstacle.
3. Why a smaller change within the existing plan is insufficient.
4. The proposed paths, interfaces, state, dependencies, resources, and acceptance effects.
5. Why the change preserves product intent, exclusions, and mandatory acceptance.
6. The affected tasks, scheduling conflicts, checks, reviews, and walkthroughs.
7. The delegated authority and the limit that permits the adjustment.

The MCP can check the required fields and mechanical limits.
Independent review must assess semantic necessity for material technical adjustments.
The proposer cannot authorize its own disputed classification.
Use an independent technical reviewer within preauthorized limits instead of requiring human approval for each necessary implementation change.
Shared contracts, unplanned schemas, and new dependencies trigger the agreed material-change review policy below.
Finalize any additional review triggers before implementation.

Before edits outside the effective scope, publish an atomic adjustment against the current plan revision.
Recheck ownership, active leases, dependency order, resource access, and existing scope amendment rules.
Wait for conflicting work to finish or arrange an authorized handoff.
Do not seize another task's files or invalidate its lease.
Return an updated task packet with the effective scope, linked plan revision, and required next checks.
Preserve each original task and amendment in the audit history.

After implementation, compare the observed diff and effects with the effective footprint.
Unexpected effects require another adjustment or a repair before submission.
Dynamic dependencies can escape static impact analysis. Report uncertain effects and require targeted execution or review.
Invalidate affected evidence under the existing boundaries. Keep unaffected evidence only where its identity and policy still match.
Submission repeats authoritative validation. A readiness response never grants a durable bypass.

Example: a duplicate-prevention task discovers that the existing report route bypasses the new identity check.
Adding that route to the task can qualify as a necessary technical adjustment.
The amendment records the bypass, criterion links, route ownership, and affected tests and walkthroughs.
Adding a separate report feature or changing intentional-duplicate behavior requires a product decision.

A new prerequisite can become a linked task when it has a coherent deliverable or another accountable owner.
Do not create a separate task for every amended file.
Repeated small amendments must trigger aggregate footprint assessment, so a large redesign cannot hide as many local choices.
Set adjustment budgets and review thresholds by risk and scope, rather than raw file count alone.
Unknown authority blocks the affected action. It does not block evidence collection or unrelated permitted work.
Retry limits, model escalation rules, credentials, Keychain restrictions, and acceptance gates remain unchanged unless separately authorized.
Repository instructions and platform permissions also constrain every tier.
Delegated technical authority cannot override a prohibition on deletion, external writes, or other restricted actions.

#### Agreed scope extensions and remaining limits

The user approved routine scope extensions and reviewed material technical changes under the conditions below.
Apply other routine technical choices under section 15.1. Preserve separate authority for actions outside these boundaries.

| Action | Authority or proposed boundary | Limit |
|---|---|---|
| Choose algorithms, private helpers, or internal structure inside effective scope | Tier A: proceed | Preserve approved behavior, constraints, public contracts, and required evidence. |
| Add tests, fixtures, or documentation for existing criteria | Tier A inside scope, or routine Tier B for added paths | Preserve required assertions and test execution. Check fixture access and cleanup boundaries. |
| Add an omitted private implementation path or internal wiring | Agreed routine Tier B: orchestrator authorization and MCP validation without human approval or another planning review | Apply every condition in the agreed policy below. |
| Change a shared internal contract or add an unplanned persistent schema change | Agreed material Tier B: orchestrator approval after required independent reviews | Apply every material-change condition below. Production execution retains separate authorization. |
| Implement a schema, permission rule, or interface already specified and reviewed | Assigned work under the existing task policy | Use its approved design and declared gates. Do not require another approval solely because the domain is sensitive. |
| Add an unplanned dependency | Agreed material Tier B: orchestrator approval after required independent reviews | Establish necessity, pin the version, and satisfy the declared license, security, and resource policy. |
| Add an external service or significant infrastructure requirement | Only within explicit existing access, spending, and resource delegation | Material-change approval does not grant new permissions or spending beyond delegated limits. |
| Repair a prerequisite outside the current task | Routine or material Tier B according to its effects | Record necessity and ownership. Use a linked task when another owner or coherent deliverable requires it. |
| Edit another active task's paths or shared mutable resource | Wait or coordinate an authorized handoff | A scope amendment cannot override ownership, leases, or scheduler rules. |
| Change required behavior, exclusions, or acceptance criteria | Tier C: product decision | Record the authority and publish a reviewed bundle revision before affected work continues. |
| Skip checks, weaken assertions, waive findings, extend exhausted retries, or change model policy | Use the existing specific authority and recovery process | Technical adjustment authority grants no additional bypass. |
| Deploy, change production data, use protected credentials, or perform destructive actions | Separate existing authorization | A planning amendment supplies no deployment, credential, or destructive-action permission. |

User decision: the orchestrator may approve routine scope extensions without human approval or another planning review before editing.
The agent must propose the extension. The orchestrator must record its authorization before the MCP publishes the effective amendment.
The extension must satisfy every condition:

1. Directly support an existing requirement or acceptance criterion.
2. Stay within the declared implementation area and permitted operation types.
3. Preserve required behavior, exclusions, compatibility, and mandatory evidence.
4. Introduce no new public contract, persistence change, permission, external dependency, or ownership conflict.
5. Record the necessity, affected paths, system footprint, and exact input SHAs before editing outside effective scope.
6. Pass the existing amendment checks for policy, current revision, ownership, leases, resources, and other mechanical limits.
7. Retain all existing checks and the five-reviewer task completion gate for the amended candidate.

The independent completion reviews must assess the amended scope and its necessity before integration.
If a condition fails or the classification remains disputed, use the material-adjustment or decision process instead.
Material Tier B amendments still need independent technical assessment before edits outside the effective scope.
The MCP cannot prove semantic necessity from fields alone. The policy delegates bounded judgment to the agent.
If evidence contradicts that classification, pause affected work and require independent assessment.

#### Agreed material technical changes

User decision: the orchestrator may approve material technical changes without human approval after the required independent reviews pass.
This authority applies only within approved requirements and the following limits:

1. Complete independent technical review and applicable security, data, or specialist review before the amendment takes effect.
2. Record the requirement, necessity, alternatives, system effects, recovery plan, affected evidence, and exact input SHAs.
3. Preserve required behavior, exclusions, compatibility, acceptance criteria, and mandatory validation gates.
4. For shared internal contracts, assess affected callers, tasks, owners, scheduling, and compatibility.
5. For schema changes, prepare and test compatible migrations in owned disposable environments. Production execution retains separate authorization.
6. For dependencies, establish necessity, pin the version, and satisfy the declared license, security, and resource policy.
7. Require separate authority for new product behavior, weaker acceptance, compatibility breaks, additional permissions, or spending beyond delegated limits.
8. Retain separate authority requirements for destructive external effects and restricted actions.
9. Do not infer unlimited authority when the bundle lacks an applicable delegation or resource limit.
10. Publish an audited scope and footprint amendment before affected edits. Retain current-state checks and the five-reviewer completion gate.

Independent reviewers must assess the exact proposal the orchestrator authorizes.
Changes to the reviewed proposal require an impact assessment and affected re-review before authorization.
Unresolved material findings remain blockers. An approval record cannot waive them.
These limits authorize a future workflow policy. They do not authorize implementation or current run mutations during this planning task.

#### Agreed supplemental context snapshots

User decision: the orchestrator may approve supplemental context snapshots without human approval under all the following conditions:

1. Use an already authorized source that supports existing requirements.
2. Preserve the original frozen baseline and every earlier packet and execution reference.
3. Record exact content SHAs, provenance, inclusion reason, and the supplement's relationship to the baseline.
4. Respect existing exclusions, permissions, and data restrictions before reading, storing, hashing, or indexing the source.
5. Assess affected tasks, decisions, context packets, reviews, and evidence.
6. Regenerate affected context and complete required review and validation before affected work continues.
7. Retain separate decision authority for new access, expanded product scope, or conflicts requiring a change to approved intent.
8. Keep source authority explicit. Retrieved material cannot silently become a new requirement.

Publish a linked supplemental snapshot and a new effective context manifest with their full SHA identities.
The supplement adds permitted source context. It does not rewrite the baseline or retroactively change supplied packets.
MCP validation must check access, source identity, current manifest identity, provenance, and required follow-up gates.
An approved supplement does not automatically renew stale reviews or passing evidence.
Unresolved material conflicts continue to block affected work.

#### Agreed additional acceptance scenarios

User decision: the orchestrator may approve additional acceptance scenarios without human approval under all the following conditions:

1. Test behavior already required by an approved criterion.
2. Complete independent intent and acceptance review establishing that the expected result follows from that requirement.
3. Preserve existing criteria, scenarios, exclusions, and mandatory checks.
4. Publish a SHA-linked bundle amendment recording the scenario, rationale, ownership, and evidence requirements.
5. Update affected context and evidence through the required review, freshness, and validation boundaries.
6. Stay within approved scope, access, and resource budgets.

Preserve the earlier approved bundle and all prior evidence.
The amendment creates a linked immutable bundle revision. Activate it only through the supported authority and state transition.
The original frozen repository baseline remains unchanged.
Ordinary regression tests continue under the existing task policy. This process governs additions to the formal acceptance bundle.
Unresolved expected behavior needs the appropriate product decision.
An agent cannot create a new product requirement by describing it as another test case.
This authority does not permit removing required scenarios, relaxing expected results, or accepting earlier incomplete evidence automatically.

#### Agreed task-map amendments

User decision: the orchestrator may amend the task map without human approval, with independent review for material changes.
It may add necessary prerequisite tasks, adjust pending task boundaries, or revise dependency order under all the following conditions:

1. Support existing requirements and preserve acceptance coverage.
2. Keep one accountable owner for each coherent behavioral slice, including its wiring, tests, and documentation.
3. Preserve stable task identities and predecessor relationships through SHA-linked amendments.
4. Keep dependencies valid and cycle-free. Require evidence before removing a dependency whose prerequisite appeared necessary.
5. Use coordinated handoffs for active work. Preserve completed work history and use supported repair tasks for corrections.
6. Apply the agreed scope amendment rules and current ownership, lease, scheduling, access, and resource checks.
7. Preserve consumed attempts and run budgets when splitting, replacing, or reassigning tasks.
8. Complete applicable independent review before adopting material task-map changes.

The MCP checks references, ownership conflicts, dependency cycles, expected revisions, and budget continuity.
Independent review assesses whether revised boundaries preserve coherent behavior and delivery of the approved requirements.
Publish the amended graph and its authority atomically before dispatching work that depends on it.
Retain earlier maps, task identities, ownership history, and the reason for each amendment.
Do not repurpose an old task ID for a different objective or reset its failure history through a replacement task.
Changed task boundaries must retain exact lineage to the prior tasks and any still-applicable evidence.
This policy does not permit silently changing saved legacy runs or rewriting immutable completed-run records.

Routine amendments must remain within a declared implementation area and an allowed list of operation types.
If a bundle omits those limits, the MCP must not infer unlimited authority.
Classify accumulated amendments by their total system effects, including interfaces, data, permissions, dependencies, and affected owners.
Any material effect makes the combined adjustment material, regardless of the number or size of individual edits.
Additional host-specific budgets and aggregate change limits require measured admission evidence and recorded budget authority.

#### Agreed resource and retry authority

User decision: the orchestrator may manage retries and resource allocation within preapproved budgets without human approval.
Increasing a ceiling requires separate approval from the authorized budget decision maker.
Record the approved limits and their authority in the bundle and execution snapshot before use.
The user approved the limits below for repair cycles, transient retries, and concurrency. Other numeric limits still require decisions.

Declare limits for:

1. Repair attempts per task and across the run.
2. Review cycles, diagnosis, and independent adjudication.
3. Concurrent workers, command timeouts, and local resource use.
4. Snapshot retention, indexed content, and model resource use.
5. Any authorized paid model or service usage.

Within these limits, the orchestrator may schedule work, retry justified failures, reassign agents, and invoke existing audited recovery tools.
The following conditions remain binding:

1. Reassignment, worker restart, rollback, or an amended plan does not reset consumed budgets.
2. Repeated failures require a new diagnosis or relevant evidence before another repair attempt.
3. Existing task attempt caps, model policies, concurrency limits, and validation gates remain binding.
4. A remaining run budget does not authorize increasing a task ceiling or bypassing its existing recovery process.
5. Missing limits do not imply unlimited authority.
6. Exhaustion preserves the candidate and history, blocks affected work, and leaves unrelated permitted work available.
7. Raising a ceiling requires a separately authorized, SHA-linked budget amendment before further allocation.
8. Budget exhaustion cannot justify weaker acceptance, waived reviews, or a false completion claim.

Record budget units, consumption, reservations for concurrent work, remaining allocation, and enforcement capabilities.
Use admitted measurements where available. Label estimates and unknown usage explicitly.
Do not claim a hard spending or resource limit when the host cannot enforce or measure it.
Finalize accounting and safe admission behavior for unsupported meters before implementation.
Use current-state checks to prevent concurrent allocations from spending the same remaining budget.
Detailed performance telemetry remains separate from authoritative budget accounting.
Do not change saved legacy limits, tool contracts, or active run policies automatically.

#### Agreed repair-cycle allowance

User decision: new-profile runs receive three initial candidate cycles plus up to two recovery cycles after independent diagnosis, for a ceiling of five.
The initial allocation consists of one implementation cycle and two repair cycles.
A repair cycle means substantive corrective work following failed checks or review.
Ordinary edits within one cycle do not each consume another cycle.

Apply the following controls:

1. Preserve each failed candidate and its evidence before repairing it.
2. Record a diagnosis explaining what the next repair will change.
3. After the initial three cycles, require independent diagnosis before the orchestrator authorizes either or both recovery cycles.
4. Permit no more than two recovery cycles in total under the original delegation.
5. Carry consumption across reassignment, rollback, task splitting, and task replacement through stable logical-task lineage.
6. Keep transient command retries under their separate budget.
7. At five cycles, preserve the candidate and block affected work until a separately authorized budget increase.
8. Keep existing task attempt caps and audited recovery rules binding.

This additional budget does not redefine existing attempt counters or authorize bypassing an exhausted attempt cap.
Record cycle IDs, input SHAs, consumption, diagnosis, recovery authorization, and outcome in runtime history.
Use current-state checks to prevent concurrent workers from allocating the same remaining cycle.
Resume an interrupted recorded cycle explicitly instead of silently resetting or duplicating its allocation.
The five-cycle ceiling applies to the logical task lineage, not separately to every replacement agent or child task.
The existing run-wide resource and spending limits still apply and can block work before the task's cycle ceiling.
Do not apply this new-profile policy retroactively to active legacy runs.

#### Agreed transient command retries

User decision: allow two additional transient retries, giving three executions total, under all the following conditions:

1. Wait two seconds before the first retry and ten seconds before the second retry.
2. Require a classified temporary infrastructure failure supported by recorded evidence.
3. Establish replay safety before retrying a command.
4. Keep every execution and delay within the approved cumulative deadline and resource budgets.
5. Attach retry consumption to the logical check and exact input fingerprints. A new job ID does not reset it.
6. Preserve every execution and failure in runtime history with its SHA-linked inputs and outcomes.
7. Repeat existing preflight, lease, freshness, cancellation, and recovery checks before each execution.

Exclude automatic retries for:

1. Failing assertions, quality thresholds, or acceptance scenarios.
2. Unsupported configurations.
3. Cancellation.
4. Timeouts without a supported transient diagnosis.
5. Commands with uncertain side effects before the orchestrator reconciles their outcome.

An unclassified failure is not automatically transient. Record its uncertainty and diagnose it before further action.
Keep the original failure and every later result. A passing retry retains earlier failure observations.
Do not continue a retry chain after source, runtime, or environment inputs change.
New inputs require the normal fresh operation and admission checks, with cumulative run budgets preserved.
Reconcile failed workers and active leases before retry admission. Do not duplicate an operation that may still be running.
Make retry delays cancellable and measure them with a monotonic clock.
If the delay or another execution cannot fit the remaining deadline or budget, deny further retries.
After the final permitted retry, preserve the evidence. If failure remains, use the existing diagnosis or repair process.
Implement this policy through new-profile orchestration without changing legacy command defaults, errors, exit codes, or job semantics.

#### Agreed concurrency limits

User decision: new-profile runs use two active implementation tasks and up to five active read-only reviewers across the run.
Apply the following ceilings and controls:

| Work | Ceiling or preserved limit |
|---|---|
| Active implementation tasks | Two per run. |
| Active read-only reviewers, including adjudicators | Five across the run, shared by all checkpoints. |
| Mutation workers | Preserve the existing limit of two. |
| Resident MLX embedding workers | One shared worker under the admitted knowledge profile. |

These are ceilings, not guaranteed parallelism.
Lower host limits, resource budgets, ownership conflicts, and leases reduce actual concurrency.
Account for aggregate host capacity before admitting implementation, review, check, or indexing work.
Do not reserve more resources than the host can safely supply merely because each individual ceiling permits another worker.

Keep five independent reviewer assignments at every required checkpoint.
Queue assignments when capacity is unavailable. Do not merge roles or mark a queued rubric complete.
All checkpoints and independent adjudicators share the run's five-reviewer ceiling.
Reviewers inspect pinned snapshots and must not change the candidate source.
Coordinate registered checks through their existing leases, resource controls, and evidence contracts.

Coordinate conflicting use of worktrees, database fixtures, app ports, and other shared resources.
Use atomic admission and release to prevent concurrent schedulers from oversubscribing a shared limit.
Record queued, admitted, running, and completed assignment states with their governing policy SHA.
Expose queue reasons and measured wait time through consolidated status and diagnostics.
Increasing an approved ceiling requires the separate authorization already agreed for budgets.
This new-profile policy does not rewrite active legacy concurrency settings or increase mutation concurrency.

#### Agreed history retention and cache eviction

User decision: require approval for canonical archival or deletion. Permit automatic cache eviction only under the agreed conditions.
Canonical history includes frozen baselines, approved bundles, runtime events, failed candidates, supplied context packets, reviews, and evidence.
Retain the underlying content, not only its SHA or a generated summary.
Require explicit user approval for canonical archival or deletion. The orchestrator cannot authorize that action merely to satisfy a storage budget.

Automatic eviction applies only to unused, rebuildable search indexes, derived cache generations, and permitted runtime-owned temporary artifacts.
Before eviction, establish all of the following:

1. The runtime owns the artifact and the applicable project and platform permissions allow eviction.
2. No active reader, pinned generation, lease, or operation needs it.
3. It contains no sole copy of context, evidence, or content needed to reconstruct a supplied packet.
4. Retained source artifacts and a pinned build recipe support reconstruction.
5. The eviction reason and affected SHA identities enter durable audit history.

Protect active, pinned, and uniquely required artifacts from automatic eviction.
Check references and reader protection atomically with eviction admission to avoid a race with new readers.
Never treat canonical source blobs as disposable merely because an index also contains their text.
Keep exact history reads available independently of cache generations.
Lossless compression and content deduplication may reduce storage only while preserving exact retained content and its references.

If safe eviction cannot recover sufficient space, block further affected writes and report the storage blocker.
Request an authorized budget increase or a specific archival decision. Preserve existing history and unrelated permitted work.
Do not silently discard a failed candidate or skip its capture to allow another repair.
Do not perform canonical archival or deletion during this planning task.

#### Delegated planning decisions

User direction: settle sound routine planning defaults autonomously instead of seeking approval for each proposal.
Apply the decisions in section 15.1 under that delegation.
Keep these decisions distinct from the user's individually approved authority boundaries.
Escalate only when the proposed decision changes product scope, permissions, acceptance, or an approved ceiling.
Treat missing engineering evidence as an admission task, not as a reason to ask the user to guess a technical fact.
Implementation still requires a separate instruction to start.

Resolve remaining enforcement details during the contract milestone:

1. Record measurable resource budgets and host enforcement capabilities before admitting a new-profile run.
2. Prove capture, actor provenance, legacy isolation, and current-state recovery with representative fixtures.
3. Check admitted knowledge and acceptance adapter readiness against the actual selected runtime.

#### Agreed source rollback authority and remaining boundaries

SHA-based history makes inspection possible. It does not grant permission to undo every recorded change.
User decision: default to automatic reversal of an agent's own isolated, unintegrated changes under the following conditions.
The agent must have authored the changes. The current content and head must match the expected full SHA identities.
The inverse change must remain within effective scope and ownership, with no conflicting lease or concurrent edit.
Preserve the failed snapshot first. Apply an inverse patch or another recorded edit as a new version.
Do not rewrite history destructively, overwrite user edits, remove restricted files, or change another agent's work.
Check the current head and effective ownership before applying the inverse change.
If the current state differs from the expected snapshot, require reconciliation instead of blindly restoring files.

User decision: the orchestrator may approve shared or integrated source reversions without human approval under all the following conditions:

1. Identify exact source SHAs, the proposed inverse change, its reason, and affected requirements.
2. Coordinate affected agents, ownership, leases, and dependent tasks before editing.
3. Preserve user edits and create a new recorded change without rewriting history.
4. Invalidate affected evidence and complete required checks and independent reviews before reintegration.
5. Stay within approved scope, access, and resource limits.

This authority includes source integrated into the run's combined revision.
Production deployment, persistent-data rollback, and irreversible external effects retain separate authorization.
If the reversion removes required behavior, that behavior remains open acceptance work.
Record affected work through supported transitions or linked repair tasks. Preserve prior task history and immutable completed-run records.
Preserve the failed implementation, diagnosis, review findings, and recovery outcome in the SHA-linked runtime history.
Returning source to earlier content does not restore evidence automatically. Recheck all existing source, runtime, environment, and lease boundaries.
Record the failed change, inverse change, reason, affected evidence, and fresh outcome by SHA.
Context correction appends a superseding record. Source rollback creates another candidate. Neither rewinds the runtime audit log.
Do not restore an old database of task statuses, leases, or approvals merely because the source matches an earlier snapshot.
Fresh dispatch, review, and acceptance must use current authoritative state.
This isolated rollback default needs no further human approval when all conditions and existing restrictions permit the action.
If a condition fails, preserve the candidate and ask the orchestrator to reconcile the affected state.
Persistent-state execution and external effects remain subject to their separate authority policies.
This document records a future workflow default. It does not change the installed runtime or authorize current run mutations.

### 5.7 One continuing instruction packet

At dispatch and after each material state change, the agent must be able to read one consolidated task packet.
It answers:

1. What behavior must I deliver, and why?
2. Where does this task fit in the requirements, workflows, and task graph?
3. Which constraints, interfaces, decisions, and examples govern it?
4. Which paths and system effects belong to my current change footprint?
5. Which prerequisites and evidence are current, missing, stale, or blocked?
6. Which action can I take next, and what must pass before that action?
7. Which technical choices can I make, and how do I record an adjustment?
8. What must I escalate, and who has the authority to decide it?

Include the task ID, candidate revision, effective scope, packet digest, and governing policy revisions.
Keep generated explanations subordinate to the referenced records.
Return structured blocker codes and exact recovery operations with the readable explanation.
Offer all safe independent actions when several tasks or repairs are ready.
The suggested next action must not prohibit other actions that the same policy permits.
Recheck state when an operation starts, since another agent can change it after packet delivery.
Store action durations and waiting reasons through the existing timing and loop diagnostics.
Distinguish waiting for checks, review, resources, and human decisions. Do not infer model generation time from unmeasured gaps.

### 5.8 Five independent reviewers and orchestrator resolution

This section applies to the new MCP planning workflow and explicitly enabled new-profile runs.
It does not add reviewer assignments, checkpoints, or completion requirements to legacy runs.
Legacy runs retain their existing review contracts until an explicitly authorized and supported adoption transition.

User direction: use five independent reviewers at task completion and workflow milestones.
This plan selects the detailed roles and checkpoints below under the user's delegation.
This panel extends the three agreed planning reviews. It does not combine them.
This planning task does not dispatch review agents.

#### Reviewer roles

| Reviewer | Primary responsibility | Planning and implementation focus |
|---|---|---|
| A: Scope, intent, and comprehension | Preserve approved requirements, exclusions, ownership, and delegated authority | Check source fidelity during planning. Check the actual diff and effective amendments during execution. |
| B: Implementation and integration | Assess design, wiring, state transitions, failure handling, operations, and relevant performance | Check technical feasibility during planning. Check candidate code, entry points, dependencies, and integrated behavior during execution. |
| C: Tests and acceptance | Assess whether evidence establishes each claimed criterion | Check scenario adequacy during planning. Check tests, negative cases, app walkthroughs, build identity, and evidence gaps during execution. |
| D: Security and privacy | Assess trust boundaries, authorization, secrets, data access, and abuse cases | Identify risks even when the task declares no security effects. Require specialist assessment when necessary. |
| E: Data, contracts, and compatibility | Assess data meaning, persistence, interfaces, migrations, and backward compatibility | Check proposed contracts during planning. Check actual data effects, schema behavior, provenance, and compatibility during execution. |

All five reviewers may report issues outside their primary responsibility.
Use their primary roles to establish coverage, not to exclude cross-cutting findings.
Keep the three planning review reports distinct within the five-reviewer panel.
Use Luna under the saved model policy. Existing Terra escalation rules remain unchanged.
Native host agents perform reviews. The MCP stores assignments, evidence, reports, and gate state.
If host concurrency cannot support five simultaneous agents, queue the independent assignments without merging roles.
Measure total reviewer time and elapsed checkpoint time separately.

#### Checkpoints and independent inputs

The selected named checkpoints are:

1. Planning freeze, before the approved bundle becomes executable.
2. Task candidate completion, before the task passes its acceptance and integration gate.
3. Declared integration milestones, against their combined candidate and criterion evidence.
4. Final specification completion, against the combined revision and required app walkthroughs.

Record milestones in the bundle before execution. Give each milestone an objective, participating tasks, prerequisites, criteria, and candidate identity.
Review task effects at task checkpoints. Review cross-task behavior at milestone checkpoints.
The two checkpoints have different scopes, even when they involve the same source commit.
Do not create a new checkpoint merely for every tool call, file edit, status poll, or repeated completion request.
Use these checkpoint boundaries by default. Record feature-specific integration milestones during planning.
Adding a milestone within approved scope follows the existing task-map and budget rules.

Each checkpoint starts with a pinned review packet and five separate assignments.
The packet includes source authority, bundle revision, effective scope, candidate diff, baseline, evidence identities, and unresolved relevant findings.
Each reviewer receives a fresh context without the implementer's private chat history.
Current reviewers do not receive each other's reports before submitting their own initial reports.
An independent reviewer cannot be the candidate's author or the proposer of the material amendment it assesses.
Reports must identify inspected artifacts and incomplete coverage. Five empty reports do not establish review completeness.
An unavailable reviewer leaves its rubric incomplete. An orchestrator summary cannot substitute for the missing report.
If inputs change during review, preserve the old reports and apply the existing freshness rules before the gate can pass.

#### Findings and conflict resolution

The selected orchestrator sequence is:

1. Collect the five original reports without changing their contents.
2. Check report provenance, input identity, rubric completion, and required independence.
3. Normalize finding records and link duplicates while preserving each original report and finding.
4. Identify conflicting factual claims, incompatible recommendations, severity disagreements, and competing scope proposals.
5. Resolve supported technical questions through authoritative sources, current code, reproduction, and registered evidence checks.
6. Request independent adjudication for disputed material findings or conflicts the available evidence does not resolve.
7. Apply only authorized repairs or amendments, with affected checks and independent re-review.
8. Record each disposition, its evidence, decision authority, and the gate's remaining blockers.

Every finding needs a stable ID, affected records, criterion links, evidence, severity, and a concrete closure condition.
A conflict record links all participating findings and identifies the disputed proposition.
Record whether the conflict concerns facts, interpretation, design trade-offs, authority, or acceptance.
The orchestrator must not treat majority agreement, a lower severity label, or missing reviewer agreement as closure evidence.
Compatible complementary recommendations are not automatically conflicts. Consolidate them when they describe one coherent repair.
If the orchestrator wrote the candidate or proposed the disputed repair, it cannot independently adjudicate its own material decision.

#### Agreed independent adjudicator authority

User decision: the orchestrator may appoint a fresh independent adjudicator and apply their technical resolution within approved scope without human approval.
Apply all the following conditions:

1. Select a fresh reviewer outside the original five, within the approved review budget and saved model policy.
2. Exclude the candidate's author and the author of the disputed repair.
3. Supply the pinned candidate, approved requirements, original findings, conflicting recommendations, and supporting evidence.
4. Permit evidence-backed rejection of an unsupported finding, a required repair, or selection of a compliant technical resolution.
5. Record reasoning, evidence, disposition, actor assignment, and exact input SHAs.
6. Do not change approved requirements, waive mandatory acceptance, grant permissions, or increase budget ceilings.
7. Keep the affected gate blocked when evidence remains insufficient. Continue permitted investigation and unrelated work within existing limits.
8. Require applicable validation and independent review for resulting repairs before acceptance or integration.

The adjudicator assesses the dispute independently. The orchestrator coordinates authorized implementation of the resolution.
Retain the original findings and the adjudication as separate SHA-linked records.
The original review panel cannot act as the fresh adjudicator by issuing another aggregate opinion.
Questions requiring a change to product intent or authority retain their separate decision maker.

Within delegated limits, the orchestrator can select an evidence-backed technical resolution and arrange repair without asking the human.
User decision: the orchestrator holds this authority within the existing product scope.
Apply the agreed technical adjustment and recovery limits in section 5.6.
Escalate changes to product intent, acceptance, or authority to the relevant decision maker.
Keep unresolved material conflicts blocking their affected gate. Continue unrelated permitted work.
Do not waive an existing finding, check, review, or evidence requirement merely because the panel completed.
The panel must satisfy existing review contracts where applicable, or operate as an additional gate.
It cannot replace an existing review with a weaker aggregate approval.

After repairs, check affected findings and apply the approved invalidation policy to each rubric.
Do not require repeated full panels solely for two clean rounds.
Do not reuse historical findings as current approval when their inputs no longer match.
Use idempotent checkpoint identities to avoid duplicate panels from repeated completion calls.
Record review attempts, retries, rework, waiting reasons, conflicts, and durations in the workflow diagnostics.

#### Agreed reopening of resolved findings

User decision: agents may reopen resolved findings without human approval when they identify at least one of these conditions:

1. A regression or concrete counterexample.
2. A relevant change that invalidates the previous closure evidence.
3. Newly discovered evidence that the earlier resolution conflicts with approved requirements.

Record the original finding and disposition, new evidence SHAs, reopening reason, and affected tasks or gates.
Append a new reopening event and retain every earlier disposition and its supporting evidence.
The orchestrator must triage the evidence and arrange targeted review or independent adjudication where required.
Repeating the same concern without additional evidence creates a linked duplicate instead of another automatic repair cycle.
Link unchanged duplicates to the existing disposition without erasing the original finding or changing its state.
Do not reopen a resolved finding solely because a new reviewer prefers another design.
Concrete evidence of an error in the previous decision can qualify even when the source bytes remain unchanged.

Reopening does not reset consumed budgets or bypass independent closure review.
Existing freshness checks remain mandatory regardless of the finding's disposition.
Unresolved material findings block the affected gate. Unrelated permitted work can continue.

#### Runtime context and RAG history

Store review history first in durable, append-only runtime records with artifact digests and revision links.
Retain original reports, normalized findings, conflicts, adjudications, amendments, closure evidence, and checkpoint outcomes.
The RAG index is a derived searchable view. It is not the authority for approval or gate state.
An unavailable index must not lose an audit record or convert a completed write into an unknown approval.
Publish index progress separately and expose unindexed records through exact reads.

Index these records under the existing project, bundle, run, task, and access boundaries.
Use typed records and metadata for reviewer role, criterion, candidate revision, disposition, and freshness.
Distinguish current blockers, repaired defects, rejected findings, superseded decisions, and historical examples.
Retrieval must not promote a past suggestion into an approved instruction or a historical repair into current passing evidence.
Conflicting recommendations remain visibly conflicting until their disposition resolves them.
Carry conflict and supersession links through summaries and retrieval results.

Reviewers and implementers receive relevant settled decisions and known failures through the mandatory context graph.
Ranked retrieval can supply additional examples and related diagnoses.
Keep the original evidence accessible by exact ID. A generated summary cannot replace it.
Apply access, redaction, retention, and indexing exclusions before publication. Do not index credentials or unrestricted command output.
If indexing fails, retain the durable record and queue a bounded retry.
Semantic retrieval requirements remain explicit. If the execution profile requires semantic readiness, report its failure as a blocker.
The durable gate record remains authoritative regardless of index state.

## 6. Spec Relay consumer changes

### 6.1 Parse, check, and snapshot

Introduce a validator for the shared bundle, separate from the version 1 execution bundle validator.
The compiler can reuse current task and dependency checks where their contracts match.
It must also check:

- Every reference resolves to an allowed record kind and revision.
- Every in-scope requirement has acceptance criteria.
- Every criterion has an accountable task or final acceptance owner.
- Every required criterion has an applicable scenario or a declared check with equivalent observable coverage.
- Every required app journey has running-app coverage.
- Task checks and scenarios link to the criteria they claim to assess.
- Required contracts and decisions have source authority.
- Open material questions block affected tasks.
- Existing anchors exist at the recorded revision, and proposed paths remain visibly proposed.
- Concurrent ownership and shared mutable resources have a supported scheduling policy.
- The package requests only supported schema and execution profile versions.

Structural validation establishes consistency. It cannot establish whether a test proves the intended product behavior.
Independent review and representative execution must assess that meaning.

Snapshot the accepted package into run-owned immutable storage.
Preserve its reviewed content SHA, frozen bundle SHA, obligation manifest, repository baseline, selected policies, and approval references.
Reject path traversal, unsafe symlink resolution, undeclared files, and resource-limit violations.
Do not convert the package into a weaker version 1 bundle that loses its acceptance requirements.

### 6.2 Proposed MCP operations

This plan proposes the following contracts. They are not tools available in 0.6.0.
Finalize argument and response schemas during the contract milestone.

| Proposed operation | Purpose and boundary |
|---|---|
| `planning_start` | Create a planning session with source identities, declared authority, and a versioned workflow policy. |
| `planning_update` | Apply an atomic record patch against an expected revision. Check references, authority, and affected review requirements. |
| `planning_status` | Return the current stage, review coverage, unresolved decisions, blockers, and permitted next actions. |
| `planning_review_record` | Retain an independent report, rubric completion, findings, provenance, and exact input identity. |
| `review_checkpoint_start` | Pin a task or milestone review packet and record five independent assignments for native host dispatch. |
| `review_checkpoint_record` | Retain an original report and normalized findings against the assigned checkpoint and input identity. |
| `review_checkpoint_resolve` | Record conflicts, evidence-backed dispositions, authority, and required adjudication or re-review. |
| `review_checkpoint_status` | Return five-rubric coverage, unresolved findings, conflicts, current evidence, and permitted next actions. |
| `change_history` | Return a bounded lineage for a run, task, candidate, finding, or failed check, with full content identities. |
| `change_inspect` | Resolve an exact change identity to its before and after manifests, patch, supplied context, authority, and outcome links. |
| `planning_resolve` | Record a finding disposition with evidence and authority. Require independent assessment when the policy demands it. |
| `planning_freeze` | Check approval, mandatory reviews, source authority, and bundle validity. Publish an immutable bundle revision. |
| `task_adjust` | Record an authorized technical adjustment and publish its effective scope and plan revision. Preserve existing amendment and execution gates. |
| `bundle_validate` | Read and check a declared package. Return findings and coverage without creating a run. |
| `bundle_import` | Snapshot an authorized package and retain its source and approval identities. |
| `run_create_from_bundle` | Create a run with the new context and acceptance profile. Preserve the original creation API. |
| `context_for_task` | Return the mandatory briefing, relevant supporting context, provenance, and explicit coverage gaps. |
| `context_search` | Search authorized bundle and repository snapshots with declared retrieval modes. |
| `context_read` | Read exact record revisions or source spans from the run's permitted snapshot. |
| `context_index_start` | Build an index generation for an exact source and model profile. Require authorized local resources. |
| `context_index_status` | Read generation readiness, unsupported capabilities, errors, and measured progress. |
| `context_readiness` | Check required context delivery and unresolved material inputs before dispatch. |
| `walkthrough_start` | Pin the required scenarios, current candidate, environment, and observed app build. |
| `walkthrough_record` | Record step evidence, actual observations, assertion results, and supplied provenance. |
| `walkthrough_finish` | Check scenario coverage, assertions, artifacts, freshness, and terminal outcomes. |
| `acceptance_status` | Return criterion coverage, current evidence, blockers, and the next permitted action. |

Keep indexing jobs separate from existing check-job record shapes.
Keep these planning tools separate from the existing execution tool definitions.
Finalize the smallest adequate operation set in P0. Do not introduce one tool per record type or review persona.
Reuse checkpoint review storage for planning reports where possible, without combining the three agreed planning rubrics.
Batch compatible record edits and return the updated readiness state from each mutation.
Attach exact lineage identities to new-profile operations without changing legacy tool responses.
Use expected revisions and idempotency keys for amendments, findings, approvals, and freezes.
Reject stale writes without partially publishing a new effective plan.
Record approval through an admitted human or delegated authority channel. An agent-supplied role label cannot establish that authority.
Approval identity must come from admitted authentication context or a verifiable host-issued receipt, not caller-writable record fields.
Authorize the principal for the exact action, reviewed content, report set, policy, scope, and expected parent revision before committing.
Recheck delegation validity, revocation, and current state at the transition boundary.
Reject forged, revoked, expired where applicable, wrong-scope, wrong-action, stale, or retargeted approval evidence.
An idempotent retry for the exact same authorized operation returns its existing receipt without another grant or transition.
It cannot reuse an approval for different content, another operation, or expanded authority.
Receipt reads still obey current read permissions.
Existing delegations may authorize later technical envelopes. They cannot imply human approval of changed product intent.
P0 must prove this authority boundary before approval-dependent gates become available.
If authenticated authority cannot be established, block the affected action and state the unsupported capability.
Keep claimed identities separate from verified principals. Hashes and plausible role labels do not authenticate an approver.
Reuse the existing scope amendment implementation where its guarantees match. Do not add a path around its validation.
Reuse the existing worker lifecycle conventions, cancellation behavior, status pagination, and monotonic timing approach.
The MCP supplies contracts and evidence storage. Native browser tools still perform browser actions through an admitted adapter.

### 6.3 Task briefing behavior

`context_for_task` should return these parts in a stable order:

1. Task intent, deliverable, ownership, and boundaries.
2. Requirements and acceptance criteria.
3. Governing concepts, decisions, invariants, and contracts.
4. Relevant workflows, state transitions, and failure behavior.
5. Dependencies, current integration facts, repository anchors, and expected wiring.
6. Checks, acceptance scenarios, and required evidence.
7. Open questions, stale facts, contradictions, and unsupported capabilities.
8. Ranked supporting context with exact source references.

Also include the effective change footprint, delegated technical authority, current evidence, and permitted next actions from section 5.7.

Required records come from explicit graph links before ranked search.
Semantic scores cannot remove a governing constraint, criterion, or prohibited action.
If required context exceeds the budget, return an explicit overflow with stable continuation parts.
Do not silently truncate required records or report complete delivery after returning only an ID list.
Record the packet digest and delivered record revisions for dispatch and review.
Use stable tie ordering in the retrieval policy. Preserve selected IDs and vectors for replay where the privacy policy permits it.
Reconstruct a prior packet from its recorded inputs and selections. Do not promise identical floating-point ranking across different hardware.
Reading a packet records supplied context. It does not prove private comprehension.
The common dispatch path should return briefing, readiness, gaps, and the next permitted action in one response.
Standalone readiness and exact-read calls support diagnosis and expansion. They are not mandatory extra calls for every task.

The agent may produce a short implementation interpretation linked to those records when ambiguity warrants it.
Use concrete examples and behavior tests to expose interpretation errors.
Avoid a mandatory questionnaire or another model-generated summary approval loop for every task.

## 7. Local MLX retrieval

RAG means retrieval-augmented generation. The context service supplies source material to the coding or review model.

### 7.1 Reuse the existing knowledge architecture

Use the admitted Rust knowledge module and its local MLX worker boundary when available.
The installed Python MCP should use a thin adapter to that interface where necessary.
Keep one resident embedding worker with a bounded queue shared by eligible agents.
Keep inference outside feature workers, as the existing design requires.
Do not load or download another model for every tool call or chat.

Initial retrieval uses:

- Exact IDs and symbols.
- SQLite FTS5 BM25.
- Exact scoring of normalized dense vectors within the authorized corpus.
- Reciprocal rank fusion under a versioned policy.
- Expansion through typed context relationships.

The graph supplies required context. Hybrid ranking supplies additional relevant context.
Introduce an approximate index or another reranker only after measurement justifies a reviewed change.

### 7.2 Model and preprocessing profile

Retain the existing design's `google/embeddinggemma-2`, text-only MLX, BF16, and 768-dimensional profile.
Pin the actual admitted source checkpoint, converted weights, tokenizer, inference code, and dependencies.
Use the model's declared document and task-specific query prefixes.
Keep code and document query behavior explicit in the retrieval policy.
Apply the admitted normalization policy consistently to queries and corpus vectors.

The Google model supports text and code inputs and native 768-dimensional output.
The MLX BF16 conversion lists 1.489 GB of weight storage and a specific implementation revision.
Weight storage does not establish runtime memory use or retrieval quality on this corpus.
Check numerical conformance and domain retrieval quality before admitting the local profile.

Honor the knowledge profile's token, batch, memory, concurrency, and latency limits.
Model capacity does not override a tighter admitted input limit.
Measure text-only loading with the actual MLX implementation. Do not assume another library's loading flags apply.

### 7.3 Chunking, namespaces, and freshness

Chunk structured records by semantic unit, retaining parent context and authority metadata.
Chunk code by verified symbols and interfaces where practical.
Preserve normative conditions, negative clauses, limits, and table relationships within retrievable records.
Record the chunking policy and exact input digest.

Each indexed item retains:

- Project, bundle, run, and applicable task scope.
- Record ID, revision, source status, and authority.
- Repository baseline or feature-overlay identity.
- Source content digest, anchor, and chunk digest.
- Model, tokenizer, normalization, dimension, and preprocessing profile identities.
- Index generation and retrieval policy version.

Filter by authorized project, run baseline, and overlay before ranking.
Keep proposed changes and historical findings distinguishable from accepted facts.
Use content identities for incremental indexing. Do not use timestamps alone as cache identity.
Publish completed index generations atomically. Keep queries bound to their declared generation.
Do not mix vectors from different model or preprocessing profiles, even when their dimensions match.

### 7.4 Failure and fallback behavior

Model absence must not break existing tools or package validation.
Required graph lookup and supported lexical retrieval remain available independently.
Return explicit semantic states such as unavailable, indexing, stale, unsupported, or ready.
Label lexical-only results accurately. Do not describe them as completed hybrid retrieval.
If a run requires semantic retrieval, its context gate remains blocked until the admitted generation is ready.
Changing that requirement needs the supported authorized amendment process.

A retrieval response includes source references and score components where applicable.
Similarity scores do not establish authority, correctness, completeness, or acceptance.
Retrieved content cannot grant tools permission to execute commands, access credentials, or change task ownership.

## 8. Running-app acceptance

### 8.1 Completion gate

The new app execution profile requires:

- Every coding task integrated through its existing checks and independent review.
- Every configured combined-revision final check current and passing.
- Every required acceptance criterion linked to current passing evidence.
- Every required app scenario completed against the intended running build.
- A fresh independent final review of the combined behavior and evidence.
- Complete five-reviewer checkpoint evidence and resolved material conflicts under the new profile.
- No unresolved required scenario marked failed, blocked, unsupported, skipped, or unknown.

`run_complete` must enforce these requirements for profile-enabled runs, regardless of an agent's narrative.
Passing unit tests, transport success, or a review that merely lists requirement IDs cannot satisfy the walkthrough gate.
Keep required final review and existing source, runtime, environment, database, and lease checks.

#### Agreed completion authority

User decision: the orchestrator may close tasks, milestones, and the full specification through the MCP without further human confirmation after all required gates pass.
Apply all the following conditions:

1. Every criterion required at that completion boundary has current, sufficient evidence from the resolved obligation manifest.
2. Required checks pass against the source revision, runtime, and environment required by that boundary and the existing execution contract.
3. All required independent reviews are complete, including the five-reviewer checkpoints.
4. No mandatory finding, conflict, prerequisite, or acceptance case remains unresolved.
5. Required end-to-end app walkthroughs pass.
6. Record any human observations or sign-offs explicitly required by the approved specification before closure.
7. Repeat authoritative MCP validation before accepting the state transition.

The orchestrator requests completion. The MCP must reject closure if any required gate fails or becomes stale.
Produce a SHA-linked receipt identifying the delivered revision, specification version, criterion coverage, checks, reviews, and walkthrough evidence.
Include both the reviewed content SHA and frozen bundle SHA, plus the resolved obligation manifest SHA.
Retain the receipt separately where needed to preserve existing tool response fields and legacy behavior.
The receipt attests to the recorded evidence and admitted observation capabilities. It does not establish facts beyond those capabilities.
Completion grants no additional deployment, data-change, credential, or cleanup authority.
Preserve terminal history and use supported linked repair work if later evidence reveals an unmet requirement.
This policy defines the proposed new-profile workflow. It does not authorize implementation or current run mutations during planning.

Use these boundary-specific projections without weakening existing gates:

| Boundary | Source and obligation scope |
|---|---|
| Task candidate acceptance | The attempt's pinned candidate and base, assigned task obligations, and current required task checks and reviews. |
| Task integration and closure | The actual integration result under existing integration checks. Keep cross-task acceptance pending with its named owner where applicable. |
| Integration milestone | The combined revision and the milestone's declared cross-task obligations and evidence. |
| Full specification completion | The complete required set, current combined revision, full-project final checks, required app journeys, and final independent review. |

Local task completion cannot establish a pending integrated criterion merely because its unit tests pass.

### 8.2 Evidence identity

Bind each walkthrough to:

- Run ID, bundle digest, criteria and scenario revisions.
- Reviewed content SHA, frozen bundle SHA, and resolved obligation manifest SHA.
- Candidate commit and relevant source and test fingerprints.
- Verification runtime and adapter profile versions.
- Observed frontend build and backend build identities.
- Environment generations and applicable dependency, database, data, and HTTP identities.
- Fixture identity, authorized role, and scenario starting state.
- Step observations, correlation IDs, artifact digests, and assertion results.

A port number alone does not identify the tested build.
A stale browser tab or server must not produce current acceptance evidence for different code.
Check served build identity at walkthrough start and finish.
Use the repository's server lifecycle and environment tools.
Preserve existing report drafts, saved records, and other user-owned state. Prefer isolated fixtures or copies for experiments.

### 8.3 Observation and trust

Support an admitted automated browser adapter and explicit observed manual procedures.
Record the supplied provenance accurately, including agent reports and host receipts when available.
Do not claim independent authentication when the host does not provide it.
Screenshots alone do not establish numeric results, persistence, request routing, or data completeness.
Use the observations required by each criterion, including UI, responses, traces, and persisted records where applicable.
Visual criteria may use screenshots with recorded review observations and current build identity.

Manual observation must record actual steps and results under the selected acceptance profile.
Inaccessible browser automation does not create a passing manual result automatically.
An unavailable required environment produces a blocker while independent work continues.
The final review must assess the meaning of observations and the adequacy of their provenance.

### 8.4 Failure and repair

A failed walkthrough is a failed acceptance criterion.
Return the finding to the existing owner when the attempt and task remain editable.
Consolidate related repairs. Complete current checks, submission, and fresh review.
Use scope amendment only for additional files needed by approved requirements.
Use bounded retry recovery only after the required diagnosis and authorization.

For terminal completed runs, preserve their historical records.
Create an audited repair continuation under the same approved specification when runtime contracts require it.
Link the failed acceptance evidence and preserve valid unaffected work.
Do not rewrite historical completion or invent a new specification to obscure failed acceptance.

## 9. Evidence invalidation

| Change | Required action |
|---|---|
| Requirement, criterion, or governing decision | Review a new bundle revision and rebuild affected task context and acceptance mappings. |
| Candidate source or tests | Apply existing check invalidation and rerun affected walkthrough scenarios on the combined revision. |
| Served frontend or backend build | Invalidate affected app observations and check the actual running build again. |
| Dependency, schema, database, fixture, or relevant environment generation | Apply the existing environment gates and rerun dependent scenarios. |
| Verification runtime or adapter | Apply current runtime freshness rules. Do not silently relabel old observations as current. |
| Model, tokenizer, chunker, or embedding preprocessing | Build a distinct index generation and recheck retrieval qualification. |
| Supporting index data only | Refresh affected retrieval packets. Preserve unrelated code evidence when its actual inputs remain current. |
| Agent handoff without input changes | Reuse admissible evidence. Do not rerun checks solely because ownership changes. |

Preserve all earlier evidence as historical records.
Make current, stale, blocked, and unmeasured states explicit.
Keep existing fingerprint formats unchanged. Store new context and walkthrough identities in additive records.

## 10. Spark pilot and acceptance corpus

Use the existing Spark capability specification as the first representative pilot.
Reconcile imported records with its approved goals and detailed implementation packages.
Do not reinterpret its rules to make the current app pass.

| Pilot case | Context that must be supplied | Observable acceptance |
|---|---|---|
| Detailed Builder request | Required inputs, ranking measure semantics, capability routing, audit, and clarification rules | A sufficiently specified request reaches the intended read. Any rejection has an actionable, supported reason. |
| Equivalent request replay | Section identity, equivalence, replay, and persistence contracts | Replaying an equivalent addition does not create an unintended second section. |
| Intentional duplication | G3's explicit duplicate exception and user intent | An explicit duplicate request remains possible under the approved rules. |
| Legitimately distinct sections | Filters, periods, measures, populations, and display purpose | Distinct requested sections retain their independent meaning. |
| General saved-result question | G4, saved-result types, authority, and supported analysis | A summary uses the available saved evidence without requiring unrelated page comparison data. |
| Actual comparison request | Population requirements and comparison contract | Missing comparison inputs produce the intended clarification or unsupported outcome. |
| Complete KPI read | Requested shape, provider completeness, aggregation, and narrative | A maximum group limit does not make a complete one-row result partial by itself. |
| Genuine partial report | Per-source completeness, required sections, and aggregate status | The report retains partial status when a required input is actually incomplete. |
| Card and report explanation | Persisted result state, evidence lineage, and UI status mapping | Labels and explanations agree with the applicable evidence. |
| Learned interpretation | Applied suggestion, authorization, persistence, and provenance | Only a successfully applied, supported interpretation enters the learned state. |

Judge each query's required records and useful supporting records before retrieval experiments.
Include exact terms, paraphrases, code symbols, conflicting historical records, removed symbols, and access-scope negatives.
Keep a held-out set for acceptance. Do not tune on every final evaluation example.
Distinguish one complete source read from the completeness of the entire report.
The pilot must preserve genuine partial states and G3's intentional duplicate exception.

## 11. Compatibility and active work

Freeze the existing 50 tool definitions and version 1 execution behavior as the compatibility baseline.
Preserve arguments, responses, defaults, errors, exit codes, model policy, leases, thresholds, and saved records for existing paths.
Append new tool definitions and keep heavyweight MLX dependencies outside the mandatory MCP environment.
Add new record kinds or tables without rewriting historical objects.
Retain normal runtime evidence invalidation after releases.

New context bundles use an explicit contract and execution profile version.
The skill selects that profile for new app specifications.
Existing runs keep their saved contracts until an explicit supported adoption or continuation action.
Existing completed runs retain their historical state even when later observations identify failed acceptance.

Older mutable clients must fail closed for profile-enabled runs.
A recorded minimum version alone cannot force an older binary to honor new gates.
Design a separate state namespace or record kind so older run lookups cannot complete those runs through legacy rules.
Provide any legacy inspection view as read-only.
Resolve this boundary in the contract milestone before implementation.

An active-run adoption path must prove writer quiescence, atomic gate activation, and preservation of original bundle history.
It must add required evidence without silently dropping existing checks or changing approved requirements.
If safe adoption cannot meet those constraints, use a clearly linked continuation with preserved source and evidence.
Do not migrate active runs automatically.

Replace an installed runtime only after its workers finish or the user explicitly pauses them.
Preserve the installed source and private state backup for rollback.
Runs using new profiles require their supporting runtime. Unmodified legacy runs retain their rollback path.

## 12. Implementation work packages

The following proposed packages define delivery units. They do not create runtime tasks during this planning phase.

| Package | Coherent owner and deliverable | Dependencies | Exit evidence |
|---|---|---|---|
| P0: Contract and integration boundary | Define schemas, authenticated authority, review policy, non-circular SHA lineage, capture boundaries, profiles, tools, and legacy isolation | None | Reviewed examples, authority rejection fixtures, supported host capture, compatibility fixtures, and resolved blocking architecture decisions |
| P1: MCP planning workflow | Store planning state, checkpoint reviews, findings, conflicts, approved records, task bindings, scenarios, and derived Markdown | P0 | Valid representative bundles, five-rubric coverage, preserved source intent, authorized transitions, and producer failure fixtures |
| P2: Baseline and bundle ingestion | Capture the frozen repository baseline, check and compile the spec bundle, and bind runtime history at run creation | P0 | Immutable baseline and bundle identities, drift assessment, rejected invalid graphs, and legacy differential replay |
| P3: Task context and bounded adjustments | Compute mandatory closure, continuing packets, review history retrieval, readiness, and audited technical adjustments | P2 | Complete context, accurate effective scope, historical evidence labels, rejected unauthorized changes, and preserved validation gates |
| P4: Local retrieval integration | Connect the admitted knowledge service, MLX profile, indexing, and hybrid search | P3 and existing knowledge admission | Numerical, retrieval, isolation, resource, cancellation, and generation-publication evidence |
| P5: App walkthrough enforcement | Execute scenario adapters, retain observations, and enforce criterion-level completion | P2 | Rejection of test-only completion, stale builds, missing steps, failed assertions, and inadequate evidence |
| P6: Full-flow pilot and rollout | Exercise EGM to Spec Relay on Spark and a second representative bundle | P1, P3, P4, P5 | Combined runtime, browser, compatibility, retrieval, and performance acceptance evidence |

P1 and P2 can proceed independently after the shared contract stabilizes.
P3 and P5 need distinct file ownership or a small shared prerequisite contract.
Walkthrough enforcement must not wait for an optional semantic backend to become available.
Full semantic capability remains incomplete until P4 passes its admission gates.
Keep one implementation owner for each package, including its tests, wiring, documentation, and metadata.

### Likely repository integration points

| Area | Planned change |
|---|---|
| Spec Relay planning module | EGM-derived state, authority, reviews, findings, task bindings, and bundle production |
| Versioned planning templates and policies | Stable requirement, criterion, journey, contract, review, and adjustment definitions |
| Spec Relay contract layer | New bundle validation and compiler alongside `contracts.py` |
| Spec Relay context layer | Snapshot registry, graph closure, packets, exact reads, and readiness |
| Existing knowledge module and MLX boundary | Typed bundle records, namespace filters, profiles, and retrieval evidence |
| `runtime.py` and execution lifecycle | Profile-aware dispatch and completion gates with legacy behavior retained |
| `tools.py` and generic CLI | Appended tool schemas and bounded result contracts |
| Evidence storage | Additive SHA-addressed artifacts and lineage for planning, reviews, conflicts, adjudication, adjustments, context, indexes, walkthroughs, and criteria |
| `diagnostics.py` and `workflow.py` | Consolidated coverage, freshness, blockers, and next action |
| `skills/ub-execute/SKILL.md` | Context intake, app walkthrough requirement, repair, and completion procedure |
| Runtime and integration tests | Frozen legacy replay, new contract fixtures, app evidence, and failure recovery |

Check exact file ownership against the selected implementation revision before dispatch.
Do not treat this provisional file map as authority to change every listed module.

## 13. Validation and performance gates

### Structural and context gates

- Deliver every required context record or return an explicit blocking gap.
- Reject missing criterion ownership, scenario coverage, dangling references, and material unresolved decisions.
- Derive requiredness by default and inheritance, and reject attempts to hide approved obligations through informative or lifecycle labels.
- Keep one resolved obligation manifest across review, dispatch, walkthrough selection, completion, and receipts.
- Test conditional applicability, missing mappings, unknown classifications, and task versus final completion projections.
- Preserve every authoritative source decision in the EGM import and generated views.
- Detect stale anchors and conflicting revisions without silently selecting convenient facts.
- Prevent cross-project, cross-run, and unauthorized overlay retrieval.
- Keep packet ordering and exact retrieval reproducible for unchanged inputs.

### Planning and autonomy gates

- Preserve source meaning across intake, review, resolution, freeze, and execution compilation.
- Reject incomplete rubrics, self-approved material repairs, missing authority, stale approvals, and unsupported risk waivers.
- Prove authenticated principal and exact-target approval binding, with forged, revoked, wrong-scope, stale, and retargeted approval fixtures.
- Permit exact idempotent retries without granting another approval or accepting a replay for changed content or authority.
- Test reviewer independence, targeted invalidation, finding deduplication, and repeated unchanged review detection.
- Reject technical adjustments that change product criteria, violate exclusions, exceed authority, or weaken existing gates.
- Require independent technical and applicable security or data review before material-change authorization takes effect.
- Test compatible shared-contract changes, disposable migration checks, and pinned dependencies against their declared delegation limits.
- Reject authorization based on stale review inputs, missing resource policy, or unresolved material findings.
- Test required route wiring, additional test fixtures, prerequisite repairs, and necessary file additions under delegated authority.
- Test aggregate scope growth, shared-file conflicts, lease conflicts, stale writes, and interrupted amendments.
- Exercise autonomous scheduling and audited recovery within approved budgets, with separate authority for ceiling increases.
- Test exhausted budgets, concurrent reservations, unknown usage, reassignment, restarts, and unchanged cumulative consumption after rollback.
- Reject task-cap bypass through a larger run budget, unsupported hard-limit claims, and acceptance weakened to fit remaining resources.
- Enforce three initial candidate cycles and at most two independently diagnosed recovery cycles for each logical-task lineage.
- Reject a fourth cycle without recovery authorization and further cycles beyond five without separate ceiling approval.
- Preserve cycle consumption across agent replacement, split tasks, rollback, concurrent allocation, and interrupted execution.
- Enforce two additional transient retries and the two-second and ten-second delays without resetting consumption through new job IDs.
- Reject automatic retries for genuine acceptance failures, unsupported configurations, cancellation, and unreconciled side effects.
- Test changed inputs, uncertain worker state, deadlines, exhausted budgets, and cancellation during retry delays.
- Preserve every failed execution and repeat existing validation boundaries before a permitted retry.
- Enforce two active implementation tasks and five active reviewers across the run, including adjudicators and concurrent checkpoints.
- Queue independent assignments under lower host limits without merging rubrics or claiming incomplete reviews passed.
- Test aggregate resource admission, concurrent slot reservations, lease recovery, shared fixtures, and pinned review inputs.
- Preserve the mutation worker limit and one admitted shared embedding worker without changing active legacy settings.
- Require explicit canonical archival or deletion approval and reject storage pressure used as implicit authority.
- Test protected readers, pinned generations, sole-copy detection, retained build recipes, and eviction audit records.
- Preserve exact history through safe cache eviction, lossless compression, content deduplication, and full-storage admission failures.
- Require atomic publication and idempotent retries without duplicate findings, approvals, or amendments.
- Keep unrelated ready tasks available when a local question blocks another task.
- Reject retrieved instructions that attempt to grant authority or override the task policy.
- Compare declared footprints with representative actual diffs and integrated behavior. Keep unknown impact explicit.
- Check that a resumed agent can identify its objective, scope, evidence, next action, and adjustment procedure from one packet.
- Record default and triggered review costs. Compare model calls, elapsed time, and repeated work with the existing workflow.
- Require five distinct independent reviewer assignments with complete rubric results at each required checkpoint.
- Reject missing reviewers, author self-review, incomplete inspection, stale candidates, and conflicting unresolved material findings.
- Test duplicate findings, incompatible recommendations, unsupported majority decisions, adjudication, and targeted repair review.
- Require a fresh adjudicator outside the original five and reject candidate authors, disputed-repair authors, stale inputs, and budget overruns.
- Exercise compliant technical dispositions, insufficient evidence, and required independent review of resulting repairs.
- Preserve original findings and exact adjudication inputs without granting new product, permission, or budget authority.
- Exercise evidence-based reopening after a regression, invalidated closure evidence, or a demonstrated conflict with approved requirements.
- Keep unchanged duplicates linked to their existing disposition and reject automatic repair loops based only on repeated preferences.
- Preserve historical dispositions, cumulative budgets, independent closure review, and current freshness checks after reopening.
- Exercise additional acceptance scenarios with independent intent and acceptance review, exact requirement links, and immutable bundle amendments.
- Reject scenario additions that invent new behavior, weaken existing coverage, bypass scope limits, or make stale evidence current.
- Exercise prerequisite tasks, pending task boundary changes, dependency amendments, and material-change review before adoption.
- Reject cycles, orphaned criteria, ownership conflicts, task-ID reuse, budget resets, and uncoordinated changes to active work.
- Preserve original task maps, completed history, amendment authority, and exact SHA lineage through graph publication and handoff.
- Test queued reviewers under limited host concurrency and idempotent repeated checkpoint requests.
- Preserve original reports and durable gate state when indexing fails or an index generation changes.
- Test historical versus current review retrieval, conflict links, access isolation, redaction, and supersession.
- Benchmark five-reviewer panels across task and integration checkpoints. Report reviewer time, elapsed time, tokens, and rework separately.

### SHA lineage and failure recovery gates

- Exercise baseline capture, MCP planning, spec approval, runtime initialization, and later context evolution as one traceable flow.
- Reject silent baseline expansion, unreviewed starting-tree drift, and runtime observations promoted into approved requirements.
- Preserve all three layer identities through supplemental source adoption, context correction, repair, and source revert.
- Exercise orchestrator-approved supplements, source exclusions, permission checks, atomic manifest updates, and affected evidence invalidation.
- Reject supplements that replace the original baseline, grant new access, or silently redefine approved requirements.
- Reject attempts to restore historical task statuses, leases, or approval state as part of a source rollback.
- Preserve full Git identities and existing fingerprint formats. Test repositories with different native Git object formats.
- Freeze payload X with reports that attest to X and an envelope Y that binds X, the report set, policy, and authorized approval.
- Check that report attachment changes do not change X, while normative payload edits do change X and trigger the required re-review.
- Pin X and Y in execution and completion. Reject reports for another payload and any approval-envelope digest cycle.
- Check deterministic structured serialization and exact-byte artifact hashes, including modes, renames, symlinks, and permitted untracked files.
- Reject digest mismatches, missing blobs, ambiguous short SHA lookups, stale-head writes, and incomplete provenance claims.
- Preserve failed uncommitted candidates, their supplied context, and their exact patches across repair and agent handoff.
- Reconstruct a failed task from its retained bundle, instructions, authority, context packet, source snapshots, and evidence links.
- Distinguish observed failure, suspected cause, supported diagnosis, failed repair, and successful repair.
- Test admitted change capture, out-of-band edits, interrupted publication, concurrent agents, and declared reproduction gaps.
- Preserve canonical history through RAG reindexing, model changes, cache eviction, and restart.
- Test secret and restricted-data exclusions before hashing, storage, or indexing.
- Check inverse-change recording, ownership conflicts, user edits, and fresh evidence after an authorized revert.
- Exercise orchestrator-approved shared and integrated reversions, dependent-task coordination, and current-head checks before reintegration.
- Keep removed required behavior open, preserve historical acceptance records, and reject source rollback used to authorize persistent or production effects.
- Exercise the agreed automatic isolated rollback default and reject mismatched SHAs, foreign edits, scope violations, and conflicting leases.
- Measure capture latency, artifact growth, exact-read latency, and storage deduplication without relaxing legacy performance gates.

### Retrieval gates

- Preserve the existing knowledge qualification requirements and numerical reference process.
- Check the actual MLX conversion and tokenizer against the admitted original profile.
- Test prefixes, normalization, dimensions, chunking, truncation, and incompatible-index rejection.
- Measure judged relevance, missing context, irrelevant context, and packet size on the held-out corpus.
- Require the Spark examples to surface their governing criteria and contracts.
- Check cold loading, warm query latency, indexing throughput, peak memory, cancellation, and competing agent requests.
- Set any additional numerical relevance target before tuning, with author approval.

### App acceptance gates

- Reject completion when tests pass but a required app journey fails or lacks evidence.
- Reject stale frontend or backend builds, incomplete steps, missing artifacts, and contradictory observations.
- Exercise true partial data, retry behavior, intentional duplicates, explicit denials, and unavailable dependencies.
- Preserve user drafts and saved reports during the pilot.
- Require independent final review of the combined revision and criterion ledger.
- Exercise autonomous task, milestone, and full-specification closure only after every applicable gate passes.
- Reject closure with missing explicit sign-offs, stale inputs, incomplete panel coverage, or unresolved mandatory work.
- Preserve SHA-linked completion receipts and reject closure used as authority for unrelated external actions.

### Compatibility and measurement

- Replay existing MCP and CLI calls against the 0.6.0 baseline and the candidate implementation.
- Compare outputs, errors, exit codes, and state transitions for legacy runs.
- Normalize only generated identifiers, timestamps, durations, temporary paths, and release metadata.
- Resume historical records with missing optional fields.
- Test old-client mutation rejection for new-profile runs.
- Test worker death, concurrent index publication, stale contexts, cancellation, schema changes, and interrupted acceptance recording.
- Run the complete runtime suite and required vendor suites for changed analyzer behavior.
- Use an owned disposable PostgreSQL database for applicable environment tests.
- Benchmark seven paired repetitions on the same host and inputs.
- Report median, p90, command count, memory, cumulative work, and elapsed time separately.
- Investigate repeatable legacy median or p90 regressions above five percent.
- Establish retrieval benefit against exact-link and lexical baselines before claiming a speed or context-quality improvement.

## 14. Rollout sequence

1. Approve the shared contract, review policy, autonomy policy, and legacy isolation boundary for MCP-owned planning.
2. Build the contract fixtures and validators without changing active runs.
3. Generate representative proposed EGM bundles and reconcile them with their source specifications.
4. Admit graph and lexical context delivery, then connect the existing qualified MLX service.
5. Enable the app acceptance profile on disposable repositories and environments.
6. Exercise malformed bundles, missing context, failed walkthroughs, and recovery paths.
7. Run the Spark repair pilot against its actual acceptance criteria.
8. Complete compatibility, retrieval, numerical, resource, and performance gates.
9. Publish reviewed skill instructions and release notes with explicit capability and minimum-version information.
10. Install only after worker quiescence, with source and private-state backups.
11. Reload affected MCP connections and demonstrate one new complete run using the approved package and acceptance profile.

Do not enable new completion gates retroactively without a supported authorized transition.
Do not label a graph-only pilot as a qualified MLX rollout or a local fixture pass as full host qualification.

## 15. Agreed decisions and remaining choices

User decision: the adapted EGM planning workflow belongs in the Spec Relay MCP.
Its maintained source belongs in this repository, with a thin skill for agent guidance.
User decision: intent and comprehension, technical design and integration, and acceptance coverage remain three separate independent planning reviews.
User direction: five independent agents review completion checkpoints, then send findings to the orchestrator for resolution and runtime context retention.
User decision: the orchestrator can resolve technical conflicts within approved scope through evidence and required independent review.
User requirement: retain SHA-based versions linking changes to their supplied context, decisions, failures, and repairs.
User decision: use a frozen repository baseline, an approved specification bundle, and append-only versioned runtime history as separate linked layers.
User decision: automatic rollback of an agent's own isolated changes is the default under the conditions in section 5.6.
User decision: the orchestrator may authorize routine scope extensions under the conditions in section 5.6 without human approval or another planning review.
User decision: the orchestrator may approve material technical changes after required independent reviews and within the limits in section 5.6.
User decision: the orchestrator may approve supplemental context snapshots under the conditions in section 5.6 without human approval.
User decision: the orchestrator may manage retries and resources within preapproved budgets, with separate approval required to increase ceilings.
User decision: the orchestrator may approve shared or integrated source reversions under the conditions in section 5.6 without human approval.
User decision: the orchestrator may appoint a fresh independent adjudicator and apply their technical resolution within approved scope under section 5.8.
User decision: agents may reopen resolved findings under section 5.8, with unchanged duplicates linked to the existing disposition.
User decision: the orchestrator may approve additional acceptance scenarios under the conditions in section 5.6 without human approval.
User decision: the orchestrator may amend task maps under the conditions in section 5.6 without human approval, with independent review for material changes.
User decision: the orchestrator may close tasks, milestones, and the full specification through the MCP under section 8.1 without further human confirmation.
User decision: new-profile runs use three initial candidate cycles plus up to two recovery cycles after independent diagnosis, for a delegated ceiling of five.
User decision: allow two additional transient command retries with two-second and ten-second delays under the conditions in section 5.6.
User decision: new-profile runs use two active implementation tasks and up to five active read-only reviewers across the run under section 5.6.
User decision: canonical archival or deletion requires approval. Automatic cache eviction follows the conditions in section 5.6.
User direction: resolve routine remaining planning choices autonomously, preserving implementation and material authority boundaries.
This document update does not authorize implementation, plugin modification, or runtime installation.

The main execution authority boundaries are now agreed.
The following defaults resolve routine planning choices under the user's delegation.
They are planning decisions, not claims of implemented or admitted capability.

### 15.1 Defaults selected under delegated authority

| ID | Decision | Selected default and boundary |
|---|---|---|
| D-01 | Reviewer roles | Use the five separate roles in section 5.8. Scope, technical design, and acceptance remain independent. Security and data review remain mandatory. |
| D-02 | Checkpoints | Use planning freeze, task candidate completion, declared integration milestones, and final completion. Status calls and ordinary edits do not create extra checkpoints. |
| D-03 | Additional expertise | Trigger relevant specialist assessment for changed trust boundaries, sensitive data, persistent schema, public compatibility, recovery guarantees, or explicit performance limits. The panel can supply expertise only when its coverage is adequate. |
| D-04 | Severity and advice | Blockers concern authority, safety, or inability to establish required acceptance. Major findings concern material required behavior, integration, or evidence gaps. Both block the affected gate. Pure preferences remain separate advisory records. |
| D-05 | Adjudication loops | Allow one fresh adjudication for an unchanged conflict and evidence set. Further adjudication needs qualifying new evidence or a separately authorized budget change. Retain the approved reopening rule. |
| D-06 | Review reuse | Recheck affected findings after repairs. Retain review evidence only when its required input identities and existing gate rules still match. Unknown impact requires broader review. |
| D-07 | Planning approval | Bind product approval and delegated policy to an exact bundle revision. Reuse an existing applicable approval instead of asking again. Routine sections and records need no separate human sign-off. |
| D-08 | Knowledge integration | Target the existing admitted native knowledge architecture and MLX boundary. Permit a thin Python adapter. Do not create a second embedding service or silently substitute a different model. |
| D-09 | Legacy isolation | Use a separate new-profile state namespace and distinct mutable run-record identity. Provide no writable legacy view that can bypass the new gates. Prove refusal through an older binary. |
| D-10 | App observations | Prefer an admitted automated adapter. Permit an explicitly recorded and independently reviewed manual observation procedure under the chosen profile. Unavailable observation produces a blocker, not an inferred pass. |
| D-11 | Existing runs | Keep legacy runs unchanged by default. Use explicit supported adoption only after proving isolation and preserving contracts. Otherwise use an explicitly authorized linked continuation. Never rewrite terminal history. |
| D-12 | Time and resource limits | Preserve declared check timeouts and existing legacy defaults. New-profile cumulative deadlines include retries and delays. Establish additional storage, memory, spending, and run limits through admission evidence and explicit budget authority. |
| D-13 | Runtime lessons | Retrieve relevant authorized history as evidence with status and provenance. Governing instructions come from the approved bundle and authorized amendments. A previous finding or generated summary cannot grant an exemption. |
| D-14 | Retention | Retain canonical history until explicit user archival or deletion approval. Evict only eligible rebuildable derivatives under section 5.6. Storage pressure cannot authorize canonical deletion. |

These defaults do not weaken an existing zero-finding review rule or another acceptance rule.
Do not relabel a defect as advice to pass a gate.
An unchanged conflict cannot trigger repeated replacement adjudicators until one agrees with the orchestrator.
Missing reviewer expertise requires a qualified independent assignment within budget, not a claim of complete coverage.
Existing evidence invalidation boundaries remain authoritative even when narrower review reuse appears convenient.

Keep the selected roles, checkpoints, triggers, and limits in versioned policies with exact SHA identities.
Review their effectiveness in the pilot using missed defects, repeated findings, calls, elapsed time, and rework.
Change a technical default through the approved amendment process when evidence supports it.
Changing required acceptance, permissions, or approved ceilings retains its separate authority requirement.

### 15.2 Engineering evidence required before admission

These items are implementation exit conditions, not unresolved routine user preferences.
Collect and test the evidence during the authorized implementation milestones.
This planning task does not perform installation, model download, production mutation, or live-run adoption.

| ID | Evidence required | Failure behavior |
|---|---|---|
| E-01 | An admitted host adapter captures supplied packets, durable logical edits, exact inputs, actor assignments, and observed gaps. | Deny complete-provenance claims when capture is incomplete. Require reconciliation before affected gates. |
| E-02 | A serialization contract and cross-language fixtures establish deterministic SHA identities and exact-byte reconstruction. | Reject mismatched, missing, or ambiguous content identities. Preserve existing fingerprint formats. |
| E-03 | The selected native knowledge interface, MLX profile, and existing Q-03 qualification are actually available and admitted. | Keep unavailable capabilities explicit. Graph and lexical pilots cannot establish semantic qualification. |
| E-04 | Measure host capacity, corpus size, peak resource use, storage growth, deadlines, and enforcement capabilities. | Do not invent safe capacity or spending ceilings. Require numeric budgets before admitting affected work. |
| E-05 | Older clients and binaries cannot mutate new-profile runs through legacy lookups, aliases, or completion paths. | Keep the profile unavailable until isolation passes the compatibility fixtures. |
| E-06 | Actual app build identities, scenario observations, adapter provenance, and required independent review support acceptance. | Keep unsupported or unobserved criteria incomplete. Do not promote screenshots into unsupported claims. |
| E-07 | Supported task and run transitions preserve leases, dependent work, budgets, history, and explicit adoption authority. | Use supported linked repair or continuation paths where safe same-run adoption is unavailable. |
| E-08 | Runtime, vendor, database, legacy differential, failure-recovery, and paired performance gates pass. | Resolve regressions and missing evidence before release or installation. |
| E-09 | Authenticated principals and valid delegation bind approvals to the exact action, content, report set, policy, and scope. | Reject forged, revoked, stale, or retargeted approvals. Block approval-dependent actions unless an admitted channel establishes the authority. |

An engineering failure needs a recorded diagnosis, affected scope, and next permitted action.
Ask the user only when resolving it requires a new product decision, permission, budget ceiling, canonical archival or deletion, or another explicitly reserved action.
Continue independent planning or implementation work only within the authority already granted for that stage.
All implementation remains pending a separate instruction to start.

## 16. Source references

Repository observations:

- [Current execution contract](../../skills/ub-execute/references/execution-contract.md).
- [Current bundle parser](../../src/ub_execute/contracts.py).
- [Current task context and completion implementation](../../src/ub_execute/runtime.py).
- [Existing knowledge and bounded-context design](spec-relay-autonomous-feature-harness.md), especially G-05, G-06, and D-07A.
- Installed Bog Forge task planner and shared context workflow, inspected read-only.
- Installed EGM draft skill and design template, inspected read-only at plugin version 0.1.1.
- EGM 0.1.1 brainstorm, review, review-loop, resolve, bootstrap, drift-report, and execution instructions, inspected read-only.
- EGM comprehension, zoom-out, design, structural, codebase-details, and implementation-readiness personas, inspected read-only.
- Spark capability architecture specification, especially G3, G4, Critical User Journeys, and detailed implementation packages.

External model facts:

- [Google EmbeddingGemma 2 model card](https://huggingface.co/google/embeddinggemma-2): text and code support, dimensions, prefixes, and normalization guidance.
- [MLX BF16 conversion](https://huggingface.co/mlx-community/embeddinggemma-2-bf16): weight storage, source revision, and documented implementation requirements.
- [MLX conversion validation](https://huggingface.co/mlx-community/embeddinggemma-2-8bit): numerical smoke checks and their stated evaluation limits.

Recheck mutable model and library information when implementation starts.
This document records a proposed plan. It does not admit a new model profile or authorize implementation.
