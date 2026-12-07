# EAW receipt compatibility and runtime recovery

The compatibility repair classifies receipts from their validated runner contract.
A legacy unittest adapter can use a JSON configuration file.
That file does not become a modern command manifest because its name ends with `.json`.
Modern command manifests retain their existing report, command, hash, permission, and source checks.
The repair changes no workflow arguments, journal formats, budgets, or acceptance gates.

## Resume an existing EAW task

Use the exact release SHA in the maintenance deployment handoff.
Keep the preceding release available. Do not modify either release directory.
The default MCP can retain its preceding process until the app reconnects.
Use the exact release CLI for recovery. Do not mix runtimes within the affected run.

1. Pause EAW writers and reconcile existing jobs through supported operations.
2. Save the base workflow, effective workflow, journal head, owner, counters, budgets, and evidence references.
3. Confirm the latest recorded candidate with the preceding pinned runtime.
4. Read candidate payloads with both exact runtimes and the same interpreter and environment.
   Use the existing candidate calculation in `workflow_v2.checks` for this read-only inspection.
   Compare every payload field except `runtime`. Each field must match.
   The previous payload digest must match the journal's recorded candidate.
5. Obtain an independent review of this comparison and the compatibility repair.
   Keep its report private, without symlinks, and at most 65,536 bytes.
   Use the `workflow-v2-runtime-rebind-review` schema below.
6. Construct one `runtime_rebind` event with the original owner and both exact runtime digest maps.
   Bind the report with its repository-relative path and SHA-256.
7. Submit the event through the new release CLI's existing `transition` command.
   Use the original base compiled workflow and original journal.
   Supply the current journal head and one stable idempotency key.
8. Read status. Confirm the original owner, candidate count, repair count, and budgets remain unchanged.
   The journal gains the audited rebind event. Old evidence remains historical.
9. Collect fresh required proofs, checks, standards, five Luna reviews, Terra review, and required walkthrough evidence.
   Use the effective workflow for checks and proofs. Use the base workflow for journal transitions.
10. Continue the approved EAW tasks. Do not change frozen contracts or tool code in the feature chat.

If any unchanged-input check fails, stop the rebind and report the differing input.
Do not edit a journal, invent runtime digests, or create another candidate to conceal the difference.
An independent review must name the actual reviewer. The owner cannot approve their own rebind.

## Event and review fields

The event has exactly these fields:

```json
{
  "type": "runtime_rebind",
  "version": 1,
  "owner_agent_id": "ORIGINAL_OWNER",
  "previous_candidate_hash": "PREVIOUS_CANDIDATE_SHA256",
  "candidate_hash": "CURRENT_CANDIDATE_SHA256",
  "previous_runtime": {"workflow_v2": "OLD_DIGEST", "quality_policy": "OLD_DIGEST"},
  "current_runtime": {"workflow_v2": "NEW_DIGEST", "quality_policy": "NEW_DIGEST"},
  "review_ref": {"path": ".state/PRIVATE_REVIEW.json", "sha256": "REPORT_SHA256"}
}
```

Include `self_hosted_package` in both runtime maps when the candidate calculation includes that key.
Do not substitute release commit SHAs for runtime content digests.

The review repeats every event field except `type` and `review_ref`.
It adds `schema: "workflow-v2-runtime-rebind-review"`, `approved: true`, the independent `reviewer_agent_id`, and nonempty `finding_ids`.
Its fields must match the event exactly. Hash the final report bytes.

Use this existing CLI interface:

```sh
/path/to/exact/release/workflow-v2 transition \
  --workflow /path/to/original/base-compiled.json \
  --state /path/to/original/journal.jsonl \
  --expected-head CURRENT_JOURNAL_HEAD \
  --idempotency-key eaw-standards-runtime-rebind-RELEASE_SHA \
  --event /path/to/private-runtime-rebind-event.json
```

This procedure does not reassign an unavailable owner.
Use a separately supported ownership recovery operation if needed.
A missing ownership recovery capability remains a blocker. Do not impersonate the recorded owner.
