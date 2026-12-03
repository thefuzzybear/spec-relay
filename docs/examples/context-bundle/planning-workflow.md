# Planning workflow example

This example shows how P1 compiles an approved plan. It does not define host tools.

For authoring guidance and a draft with separate requirement and acceptance records, see the [canonical specification standard](../../canonical-specification-standard.md) and [queue draft](queue-standard-draft.json). The draft is not a compiled or approved plan.

## User journey record

`user_journey` records keep the journey identity. P0 validates required fields and scenario references.

```json
{
  "id": "UJ-PAYMENT-REVIEW",
  "revision": 1,
  "kind": "user_journey",
  "schema_version": 1,
  "body": {
    "actor": "account holder",
    "goal": "review a pending payment",
    "preconditions": ["the account has a pending payment"],
    "steps": ["open the payment", "review its details"],
    "expected_outcomes": ["the payee and amount appear"],
    "scenario_ids": ["SC-PAYMENT-REVIEW"],
    "requirement_ids": ["REQ-PAYMENT-REVIEW"]
  }
}
```

The content schema requires one requirement link. The journey and scenario must also resolve to current records. The profile foundation blocks missing content or links.

## Linked planning records

This compact example uses one source, requirement, criterion, scenario, journey, and task:

| Record | Links |
| --- | --- |
| `SRC-PAYMENT` | Approved payment specification |
| `REQ-PAYMENT-REVIEW` | `SRC-PAYMENT`, `AC-PAYMENT-REVIEW` |
| `AC-PAYMENT-REVIEW` | `REQ-PAYMENT-REVIEW`, `SC-PAYMENT-REVIEW`, owner `TASK-PAYMENT-REVIEW` |
| `SC-PAYMENT-REVIEW` | `AC-PAYMENT-REVIEW` |
| `UJ-PAYMENT-REVIEW` | `REQ-PAYMENT-REVIEW`, `SC-PAYMENT-REVIEW` |
| `TASK-PAYMENT-REVIEW` | `REQ-PAYMENT-REVIEW`, `AC-PAYMENT-REVIEW` |

Keep new graph links in external `GraphEdge` values. Each edge pins the exact source and target records. Keep the full record body in its digest. The `user_journey` record keeps that kind identity and follows its registered completeness rules.

## Compile and review

`compile_planning_snapshot` validates canonical records through P0. P1 then derives inherited applicability and resolves the P0 obligation manifest. It binds both policy identities and the unchanged V1 manifest identity.

`render_markdown` derives views from canonical record bodies. Each anchor uses the full record content SHA. This keeps anchors unique and safe for unusual record IDs. Treat a Markdown edit as a proposed record change. Update the canonical record and render the view again.

String headings keep their source text. Structured and numeric heading values use the canonical JSON form, so equal record identities produce equal Markdown views.

Append the compiled plan with `PlanningEventStore.append`. Start one `ReviewCheckpoint` with five different admitted reviewer IDs. Record each report through `record_report`. Each complete report names its role criteria and inspected record or artifact digests. The store validates each evidence reference and reviewer admission. It rejects a report for another revision or content SHA.

Record evidence uses `record:<record-id>@<revision>:<content-sha256>`. The record ID can contain `@`; the final `@<revision>` pair identifies the retained revision. The store checks the complete ID, revision, and digest against the current compiled records. A changed or missing record fails report admission.

Use three separate planning reports for scope and intent, implementation and integration, and tests and acceptance. Keep security and privacy, and data contracts and compatibility as the other two reports. A report set is complete only when all five roles pass their own required criteria. The state replay reads the full verified event stream after restart. It retains findings, conflicts, dispositions, duplicate links, and reopening events.

Use `record_disposition` to close a retained finding. The disposition must bind the exact finding and plan input. The admitted actor must match its recorded identity and authority. A repair author cannot approve that repair. Reopening needs new evidence and names the affected gates.

Readiness reports structure, source authority, context, review coverage, environment, and execution evidence as separate dimensions. A ready structure does not prove source authority or environment access.

Use `PlanningEventStore.state()` after an event write or restart. It replays the authenticated event chain and validates stored record and review identities. A retry with the same idempotency key and exact event returns the original transition. A changed event under that key fails.

## Freeze boundary

Call `PlanningEventStore.state` to replay the authenticated planning history. `prepare_freeze_approval` requires this verified state, five complete reviews, and no unresolved material findings. It validates the exact planning revision, event head, report-set digest, target inputs, catalog identity, and P0 derivation policy. The target keeps the prior V1 manifest SHA as a separate value. The composed `AuthorityVerifier` asks the host to approve the exact content and report set. It validates the approval and holds its lease while it commits the freeze event. No planning event can follow that freeze.

Store profile artifacts only through `PlanningArtifactPublisher`. Its reads and writes use the verifier's admitted profile-artifact methods. A byte budget does not grant access.
