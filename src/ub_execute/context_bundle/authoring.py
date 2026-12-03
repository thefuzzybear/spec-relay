"""Project an authoring draft into explicitly untrusted planning records."""

from .errors import ValidationError
from .identity import canonical_json, sha256_bytes


FORMAT = "spec-relay-authoring-draft-example-v1"


def _items(draft, key):
    value = draft.get(key)
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValidationError(f"Authoring draft needs an array of {key} objects.")
    return value


def _record(kind, item, fields):
    record_id = item.get("id")
    if not isinstance(record_id, str) or not record_id.strip():
        raise ValidationError("Every authoring record needs a non-empty ID.")
    result = {"id": record_id, "kind": kind, "revision": 1}
    for source, destination in fields.items():
        if source in item:
            result[destination] = item[source]
    return result


def inspect_authoring_draft(draft):
    """Make an inspectable draft, without inventing missing evidence or authority."""
    if not isinstance(draft, dict) or draft.get("format") != FORMAT:
        raise ValidationError("Provide a supported Spec Relay authoring draft.")
    # JCS validates types, nesting and the existing one-megabyte input limit.
    draft_sha256 = sha256_bytes(canonical_json(draft))
    if "records" in draft:
        if any(key in draft for key in ("sources", "requirements", "acceptance_criteria", "scenarios", "tasks")):
            raise ValidationError("Use one authoring record representation.")
        entries = _items(draft, "records")
        if len(entries) > 4096:
            raise ValidationError("Authoring draft exceeds the record limit.")
        records = []
        for entry in entries:
            if set(entry) != {"id", "kind", "revision", "schema_version", "body"}:
                raise ValidationError("Authoring records need exact identity and body fields.")
            body = entry["body"]
            if not isinstance(body, dict) or set(body) & {"id", "kind", "revision", "schema_version"}:
                raise ValidationError("Authoring record bodies cannot replace identity fields.")
            if (not isinstance(entry["id"], str) or not entry["id"].strip()
                    or not isinstance(entry["kind"], str) or not entry["kind"].strip()
                    or type(entry["revision"]) is not int or entry["revision"] < 1
                    or type(entry["schema_version"]) is not int or entry["schema_version"] < 1):
                raise ValidationError("Authoring record identity is invalid.")
            records.append({**body, **{key: entry[key] for key in ("id", "kind", "revision", "schema_version")}})
        return _result(draft_sha256, records, [])
    sources = _items(draft, "sources")
    requirements = _items(draft, "requirements")
    criteria = _items(draft, "acceptance_criteria")
    tasks = _items(draft, "tasks")
    scenarios = _items(draft, "scenarios") if "scenarios" in draft else []
    if sum(map(len, (sources, requirements, criteria, scenarios, tasks))) > 4096:
        raise ValidationError("Authoring draft exceeds the record limit.")

    records = []
    missing = []
    for source in sources:
        record = _record("source", source, {"path": "locator", "revision": "repository_revision",
                                             "sha256": "source_content_sha256"})
        # Repository observations do not imply approval by a source authority.
        record["authority"] = {"source_type": source.get("kind"), "decision_status": "observed"}
        records.append(record)
    for item in requirements:
        records.append(_record("requirement", item, {
            "text": "observable_outcome", "source_ids": "source_refs", "criteria": "criterion_ids",
        }))
    for item in criteria:
        record = _record("acceptance_criterion", item, {"action": "action", "scenario_ids": "scenario_ids",
                                                         "accountable_task": "accountable_task"})
        if "requirement" in item:
            record["requirement_ids"] = [item["requirement"]]
        if "expected" in item:
            record["expected_observations"] = [item["expected"]]
        for field in ("preconditions", "negative_conditions", "evidence_needs"):
            if field in item:
                record[field] = item[field]
        for field in ("action", "scenario_ids", "accountable_task"):
            if field not in item:
                missing.append({"record_id": record["id"], "field": field})
        records.append(record)
    for item in scenarios:
        records.append(_record("scenario", item, {"steps": "steps", "assertions": "assertions",
                                                   "criterion_ids": "criterion_ids"}))
    for item in tasks:
        record = _record("task", item, {
            "requirement_ids": "requirement_ids", "criterion_ids": "criterion_ids",
            "scope": "scope", "dependencies": "depends_on", "accountable_owner": "accountable_owner",
            "context_refs": "context_refs", "tdd_contract": "tdd_contract", "constraints": "constraints",
        })
        if "check" in item:
            record["checks"] = [item["check"]]
        for field in ("accountable_owner", "context_refs", "tdd_contract"):
            if field not in item:
                missing.append({"record_id": record["id"], "field": field})
        records.append(record)
    return _result(draft_sha256, records, missing)


def _result(draft_sha256, records, missing):
    ids = [record["id"] for record in records]
    if len(ids) != len(set(ids)):
        raise ValidationError("Authoring record IDs must be unique.")
    return {"format": FORMAT, "source_sha256": draft_sha256, "records": records,
            "missing_fields": missing, "authority_resolved": False, "freeze_ready": False,
            "limitations": ["Projection is a draft. It does not approve sources, reviews, or execution.",
                            "Run draft validation to inspect links and required coverage.",
                            "Consult the original draft for unmapped details. Its approval is not established."]}


def compile_authoring_draft(draft, *, validation_inputs=None, target_inputs=None):
    """Compile explicit record links for inspection, without authorizing a plan."""
    from .contracts import _RELATIONS
    from .identity import CanonicalRecord, GraphEdge
    from .planning import _planning_event_payload, compile_planning_snapshot, readiness_for

    if not isinstance(draft, dict) or "records" not in draft:
        raise ValidationError("Compile requires explicit authoring records.")
    projection = inspect_authoring_draft(draft)
    revision = draft.get("planning_revision", 0)
    if type(revision) is not int or revision < 0:
        raise ValidationError("Planning revision must be a non-negative integer.")
    records = []
    for entry in draft["records"]:
        records.append(CanonicalRecord(entry["id"], entry["revision"], entry["kind"],
                                       entry["schema_version"], entry["body"]))
    by_id = {record.id: record for record in records}
    edges = []
    for record in records:
        for (kind, field), (expected_kind, relation) in _RELATIONS.items():
            if kind != record.kind or field not in record.body:
                continue
            value = record.body[field]
            values = (value,) if field == "accountable_task" else value
            if not isinstance(values, (list, tuple)):
                raise ValidationError("Draft relationship fields must use explicit record IDs.")
            for target_id in values:
                if not isinstance(target_id, str) or target_id not in by_id:
                    raise ValidationError("Draft relationships must resolve to explicit record IDs.")
                target = by_id[target_id]
                if expected_kind is not None and target.kind != expected_kind:
                    raise ValidationError("Draft relationship target has the wrong record kind.")
                if len(edges) >= 16384:
                    raise ValidationError("Draft exceeds the relationship limit.")
                edges.append(GraphEdge(relation, record.reference(), target.reference(), {}))
    records.sort(key=lambda item: item.id)
    edges.sort(key=lambda item: (item.relation_schema_id, item.source.id, item.target.id))
    snapshot = compile_planning_snapshot(records, edges, revision=revision, target_inputs=target_inputs,
                                         **(validation_inputs or {}))
    readiness = readiness_for(snapshot)
    dimensions = {name: {"ready": item.ready, "blockers": list(item.blockers)}
                  for name, item in readiness.dimensions.items()}
    dimensions["source_authority"]["ready"] = False
    dimensions["source_authority"]["blockers"] = sorted(set(
        dimensions["source_authority"]["blockers"] + ["not_attested"]
    ))
    # A draft compiler has no evidence to assess runtime, execution, or context completeness.
    for name in ("environment_readiness", "execution_evidence", "context_sufficiency"):
        dimensions[name] = {"ready": None, "blockers": ["not_assessed"]}
    return {
        "source_sha256": projection["source_sha256"],
        "snapshot": _planning_event_payload(snapshot),
        "readiness": dimensions,
        "freeze_ready": False,
        "authority_resolved": False,
        "limitations": ["This is an unauthenticated draft compilation, not a planning transition.",
                        "Source approval, review, host authority, and delivery remain required."],
    }


def compile_authoring_with_baseline(draft, baseline_ref, *, validation_inputs=None):
    """Bind a proposed baseline reference into the reviewable draft identity."""
    from .identity import RecordRef

    reference = RecordRef.from_value(baseline_ref)
    if reference.kind != "repository_baseline":
        raise ValidationError("The baseline reference must identify a repository baseline.")
    return compile_authoring_draft(draft, validation_inputs=validation_inputs,
                                   target_inputs={"repository_baseline": reference.to_mapping()})
