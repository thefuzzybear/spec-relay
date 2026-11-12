"""Typed validation for canonical context records and mandatory coverage."""

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .errors import ValidationError
from .identity import sha256_json


_KINDS = {
    "source", "domain_concept", "decision", "component", "contract", "workflow",
    "constraint", "requirement", "acceptance_criterion", "user_journey",
    "scenario", "task", "policy", "baseline", "review", "authority",
}
_OBLIGATION_KINDS = {"requirement", "acceptance_criterion", "user_journey", "scenario"}
_INFORMATIVE_KINDS = {"informative", "required"}
_REFERENCE_FIELDS = {
    "source_refs": {"source"}, "criterion_ids": {"acceptance_criterion"},
    "requirement_ids": {"requirement"}, "scenario_ids": {"scenario"},
    "task_ids": {"task"}, "depends_on": {"task"}, "context_refs": None,
    "required_context": None,
}


@dataclass(frozen=True)
class Finding:
    code: str
    message: str
    record_id: str | None = None


@dataclass(frozen=True)
class ObligationManifest:
    required_ids: tuple[str, ...]
    applicable_scenario_ids: tuple[str, ...]
    owners: Mapping[str, str]
    evidence_mappings: Mapping[str, tuple[str, ...]]
    applicability: Mapping[str, bool | None]
    policy_version: str
    digest: str


@dataclass(frozen=True)
class BundleValidation:
    findings: tuple[Finding, ...]
    obligations: ObligationManifest

    @property
    def valid(self) -> bool:
        return not self.findings


def validate_bundle(
    records: Sequence[Mapping[str, Any]], *, target_inputs: Mapping[str, Any] | None = None,
    declared_coverage: Mapping[str, Sequence[str]] | None = None,
) -> BundleValidation:
    """Check typed references, authority, requiredness, coverage, and task cycles.

    A missing obligation resolves to required. Only source-approved, independently
    reviewed records can declare informative status. Applicability uses only
    explicit equality predicates against the supplied versioned target values.
    """
    _require_records(records)
    targets = dict(target_inputs or {})
    coverage = dict(declared_coverage) if isinstance(declared_coverage, Mapping) else {}
    by_id, findings = _index_records(records)
    findings.extend(_validate_declared_coverage(declared_coverage, by_id))
    digests = _record_digests(by_id, findings)
    findings.extend(_validate_record_links(by_id, digests))
    state = _collect_obligations(by_id, targets, coverage, findings)
    findings.extend(_check_coverage(state.required, state.applicable_scenarios, by_id, coverage))
    findings.extend(_check_source_authority(by_id))
    findings.extend(_check_task_cycles(by_id))
    return BundleValidation(tuple(findings), _obligation_manifest(state))


@dataclass
class _ObligationState:
    required: set[str]
    applicable_scenarios: set[str]
    owners: dict[str, str]
    evidence: dict[str, tuple[str, ...]]
    applicability: dict[str, bool | None]


def _require_records(records):
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise ValidationError("Bundle records must be a sequence of objects.")


def _index_records(records):
    findings = []
    by_id = {}
    for record in records:
        if not isinstance(record, Mapping):
            findings.append(Finding("record_shape", "Every record must be an object."))
            continue
        record_id = record.get("id")
        if not isinstance(record_id, str) or not record_id.strip():
            findings.append(Finding("record_id", "Every record needs a stable ID."))
            continue
        if record_id in by_id:
            findings.append(Finding("duplicate_id", "Record IDs must be unique.", record_id))
            continue
        by_id[record_id] = record
        _check_record_header(record_id, record, findings)
    return by_id, findings


def _check_record_header(record_id, record, findings):
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in _KINDS:
        findings.append(Finding("record_kind", "Record kind is not supported.", record_id))
    revision = record.get("revision", 1)
    if type(revision) is not int or revision < 1:
        findings.append(Finding("record_revision", "Record revision must be a positive integer.", record_id))


def _record_digests(by_id, findings):
    digests = {}
    for record_id, record in by_id.items():
        actual = sha256_json({key: value for key, value in record.items() if key != "content_digest"})
        digests[record_id] = actual
        declared = record.get("content_digest")
        if declared is not None and declared != actual:
            findings.append(Finding("record_digest_mismatch", "Record content does not match its declared digest.", record_id))
    return digests


def _validate_record_links(by_id, digests):
    findings = []
    for record_id, record in by_id.items():
        findings.extend(_check_references(record_id, record, by_id, digests))
    findings.extend(_check_requirement_criterion_links(by_id))
    return findings


def _check_requirement_criterion_links(by_id):
    findings = []
    for requirement_id, requirement in by_id.items():
        if requirement.get("kind") != "requirement":
            continue
        for criterion_id in _ids(requirement, "criterion_ids"):
            criterion = by_id.get(criterion_id)
            if criterion is not None and requirement_id not in _ids(criterion, "requirement_ids"):
                findings.append(Finding("requirement_criterion_link", "Requirement and criterion links must be reciprocal.", criterion_id))
    return findings


def _collect_obligations(by_id, targets, coverage, findings):
    state = _ObligationState(set(), set(), {}, {}, {})
    for record_id, record in by_id.items():
        _collect_one_obligation(record_id, record, by_id, targets, coverage, findings, state)
    return state


def _collect_one_obligation(record_id, record, by_id, targets, coverage, findings, state):
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in _OBLIGATION_KINDS:
        return
    if not _is_required(record_id, kind, record, by_id, findings):
        return
    state.required.add(record_id)
    if kind == "acceptance_criterion":
        _collect_criterion(record_id, record, by_id, coverage, findings, state)
    elif kind == "requirement" and not _ids(record, "criterion_ids"):
        findings.append(Finding("missing_criteria", "Every in-scope requirement needs acceptance criteria.", record_id))
    elif kind == "scenario":
        _collect_scenario(record_id, record, targets, findings, state)
    elif kind == "user_journey":
        _collect_journey(record_id, record, coverage, findings, state)


def _collect_journey(record_id, record, coverage, findings, state):
    scenarios = tuple(_ids(record, "scenario_ids"))
    checks = tuple(_ids_from_coverage(coverage.get(record_id, ())))
    state.evidence[record_id] = scenarios + checks
    if not scenarios and not checks:
        findings.append(Finding("missing_scenario_coverage", "Every required user journey needs scenario or observable check coverage.", record_id))


def _is_required(record_id, kind, record, by_id, findings):
    obligation = record.get("obligation", "required")
    if not isinstance(obligation, str) or obligation not in _INFORMATIVE_KINDS:
        findings.append(Finding("obligation_value", "Obligation must be required or informative.", record_id))
        return True
    return _is_informative_required(record_id, kind, obligation, record, by_id, findings)


def _is_informative_required(record_id, kind, obligation, record, by_id, findings):
    inherited = _is_inherited_required(record_id, kind, by_id)
    if obligation == "informative" and inherited:
        findings.append(Finding("inherited_obligation", "An informative child cannot override an inherited required obligation.", record_id))
        return True
    if obligation == "informative":
        if not _has_informative_authority(record):
            findings.append(Finding("informative_authority", "Informative classification needs approved source authority and independent intent review.", record_id))
            return True
        return False
    return True


def _has_informative_authority(record):
    authority = record.get("authority", {})
    return (
        isinstance(authority, Mapping)
        and authority.get("decision_status") == "approved"
        and authority.get("independent_intent_review") is True
    )


def _collect_criterion(record_id, record, by_id, coverage, findings, state):
    _collect_criterion_owner(record_id, record, by_id, findings, state)
    _collect_observable_evidence(record_id, record, coverage, findings, state)
    if not _ids(record, "requirement_ids"):
        findings.append(Finding("criterion_requirement", "Every criterion must link to a requirement.", record_id))


def _collect_criterion_owner(record_id, record, by_id, findings, state):
    owner = record.get("accountable_task")
    if not isinstance(owner, str) or not owner.strip() or owner not in by_id or by_id[owner].get("kind") != "task":
        findings.append(Finding("missing_owner", "Every criterion needs an accountable task.", record_id))
    else:
        state.owners[record_id] = owner
        _check_task_trace(record_id, record, by_id[owner], findings)


def _collect_observable_evidence(record_id, record, coverage, findings, state):
    mappings = tuple(_ids(record, "scenario_ids"))
    state.evidence[record_id] = mappings + tuple(_ids_from_coverage(coverage.get(record_id, ())))
    if not mappings and not coverage.get(record_id):
        findings.append(Finding("missing_scenario_coverage", "Every required criterion needs a scenario or declared observable check.", record_id))


def _validate_declared_coverage(declared, by_id):
    if declared is None:
        return []
    if not isinstance(declared, Mapping):
        return [Finding("coverage_shape", "Declared coverage must map record IDs to observable check IDs.")]
    findings = []
    for record_id, checks in declared.items():
        record = by_id.get(record_id) if isinstance(record_id, str) else None
        kind = record.get("kind") if record is not None else None
        if record is None or not isinstance(kind, str) or kind not in {"acceptance_criterion", "user_journey"}:
            findings.append(Finding("coverage_unknown_criterion", "Declared coverage must name a known criterion or user journey.", record_id if isinstance(record_id, str) else None))
        if not _valid_coverage_checks(checks):
            findings.append(Finding("coverage_shape", "Coverage entries must be non-empty observable check IDs.", record_id if isinstance(record_id, str) else None))
    return findings


def _valid_coverage_checks(checks):
    return isinstance(checks, Sequence) and not isinstance(checks, (str, bytes)) and bool(checks) and all(
        isinstance(item, str) and item.strip() for item in checks
    )


def _check_task_trace(criterion_id, criterion, task, findings):
    task_id = task.get("id")
    linked_criteria = _ids(task, "criterion_ids")
    linked_requirements = set(_ids(task, "requirement_ids"))
    criterion_requirements = set(_ids(criterion, "requirement_ids"))
    if criterion_id not in linked_criteria or not criterion_requirements <= linked_requirements:
        findings.append(Finding("task_criterion_link", "The accountable task must link to its criterion and requirement.", task_id))


def _collect_scenario(record_id, record, targets, findings, state):
    result = _applicable(record.get("applicability"), targets)
    state.applicability[record_id] = result
    if result is True:
        state.applicable_scenarios.add(record_id)
    elif result is None:
        findings.append(Finding("unknown_applicability", "Scenario applicability is unknown for the target.", record_id))


def _check_coverage(required, applicable_scenarios, by_id, coverage):
    findings = []
    for criterion_id in required:
        criterion = by_id[criterion_id]
        if criterion.get("kind") != "acceptance_criterion":
            continue
        linked = _ids(criterion, "scenario_ids")
        if linked and not any(item in applicable_scenarios for item in linked) and not coverage.get(criterion_id):
            findings.append(Finding("inapplicable_scenario_coverage", "No declared scenario applies to the current target.", criterion_id))
        for scenario_id in linked:
            if scenario_id in by_id and criterion_id not in _ids(by_id[scenario_id], "criterion_ids"):
                findings.append(Finding("scenario_backlink", "Scenario coverage must link back to its criterion.", scenario_id))
    return findings


def _obligation_manifest(state):
    body = {
        "policy_version": "obligation-manifest-v1",
        "required_ids": tuple(sorted(state.required)),
        "applicable_scenario_ids": tuple(sorted(state.applicable_scenarios)),
        "owners": state.owners,
        "evidence_mappings": state.evidence,
        "applicability": state.applicability,
    }
    return ObligationManifest(
        required_ids=body["required_ids"],
        applicable_scenario_ids=body["applicable_scenario_ids"],
        owners=state.owners,
        evidence_mappings=state.evidence,
        applicability=state.applicability,
        policy_version="obligation-manifest-v1",
        digest=sha256_json(body),
    )


def _ids(record: Mapping[str, Any], field: str) -> tuple[str, ...]:
    value = record.get(field, ())
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return tuple(ref_id for item in value if (ref_id := _reference_id(item)) is not None)
    return ()


def _reference_id(item):
    if isinstance(item, str):
        return item
    if isinstance(item, Mapping) and isinstance(item.get("id"), str):
        return item["id"]
    return None


def _ids_from_coverage(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return tuple(item for item in value if isinstance(item, str) and item.strip())
    return ()


def _check_references(record_id, record, by_id, record_digests):
    findings = []
    for field, allowed_kinds in _REFERENCE_FIELDS.items():
        findings.extend(_check_reference_field(record_id, field, record.get(field, ()), allowed_kinds, by_id, record_digests))
    return findings


def _check_reference_field(record_id, field, raw, allowed_kinds, by_id, record_digests):
    if isinstance(raw, str):
        raw = (raw,)
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return [Finding("reference_shape", f"{field} must contain references.", record_id)] if raw else []
    findings = []
    for item in raw:
        findings.extend(_check_reference_item(record_id, field, item, allowed_kinds, by_id, record_digests))
    return findings


def _check_reference_item(record_id, field, item, allowed_kinds, by_id, record_digests):
    ref_id = item.get("id") if isinstance(item, Mapping) else item
    target = by_id.get(ref_id) if isinstance(ref_id, str) else None
    if target is None:
        return [Finding("dangling_reference", f"{field} contains an unresolved reference.", record_id)]
    findings = []
    target_kind = target.get("kind")
    if allowed_kinds and (not isinstance(target_kind, str) or target_kind not in _KINDS or target_kind not in allowed_kinds):
        findings.append(Finding("wrong_reference_kind", f"{field} refers to the wrong record kind.", record_id))
    if isinstance(item, Mapping):
        findings.extend(_check_reference_revision(record_id, item, target))
        findings.extend(_check_reference_digest(record_id, item, ref_id, record_digests))
    return findings


def _check_reference_revision(record_id, reference, target):
    revision = reference.get("revision")
    if revision is not None and revision != target.get("revision", 1):
        return [Finding("stale_reference", "Reference revision does not match the target record.", record_id)]
    return []


def _check_reference_digest(record_id, reference, ref_id, record_digests):
    digest = reference.get("digest")
    if digest is not None and digest != record_digests[ref_id]:
        return [Finding("wrong_reference_digest", "Reference digest does not match target content.", record_id)]
    return []


def _check_source_authority(by_id):
    findings = []
    sources = {record_id for record_id, record in by_id.items() if record.get("kind") == "source"}
    for source_id in sources:
        authority = by_id[source_id].get("authority")
        status = authority.get("decision_status") if isinstance(authority, Mapping) else None
        if not isinstance(status, str) or status not in {"approved", "accepted"}:
            findings.append(Finding("source_authority_status", "Source authority needs an approved or accepted decision status.", source_id))
    for record_id, record in by_id.items():
        kind = record.get("kind")
        if isinstance(kind, str) and kind in {"requirement", "contract", "decision", "constraint"}:
            if not set(_ids(record, "source_refs")) & sources:
                findings.append(Finding("missing_source_authority", "Normative records need source authority.", record_id))
    return findings


def _is_inherited_required(record_id, kind, by_id):
    """Return true when a required parent links to this record."""
    return any(_parent_is_required(parent, by_id) for parent in _required_parents(record_id, kind, by_id))


def _required_parents(record_id, kind, by_id):
    if kind == "acceptance_criterion":
        return (
            parent for parent in by_id.values()
            if parent.get("kind") == "requirement"
            and (record_id in _ids(parent, "criterion_ids") or parent.get("id") in _ids(by_id[record_id], "requirement_ids"))
        )
    if kind == "scenario":
        return (
            parent for parent in by_id.values()
            if parent.get("kind") == "acceptance_criterion" and record_id in _ids(parent, "scenario_ids")
        )
    return ()


def _parent_is_required(parent, by_id):
    status = parent.get("obligation", "required")
    return status == "required" or (
        status == "informative" and _is_inherited_required(parent.get("id"), parent.get("kind"), by_id)
    )


def _applicable(predicate, target_inputs):
    if predicate in (None, {}):
        return True
    if not isinstance(predicate, Mapping):
        return None
    equals = predicate.get("equals", {})
    if not isinstance(equals, Mapping) or not equals:
        return None
    return _equals_applicability(equals, target_inputs)


def _equals_applicability(equals, target_inputs):
    unknown = False
    for key, expected in equals.items():
        if key not in target_inputs:
            unknown = True
        elif target_inputs[key] != expected:
            return False
    return None if unknown else True


def _check_task_cycles(by_id):
    graph = _task_graph(by_id)
    findings = _dangling_task_findings(graph)
    findings.extend(_cycle_findings(graph))
    return findings


def _task_graph(by_id):
    return {record_id: _ids(record, "depends_on") for record_id, record in by_id.items() if record.get("kind") == "task"}


def _dangling_task_findings(graph):
    return [
        Finding("dangling_task_dependency", "Task dependency is unresolved.", task_id)
        for task_id, parents in graph.items()
        if any(parent not in graph for parent in parents)
    ]


def _cycle_findings(graph):
    findings = []
    visiting: set[str] = set()
    visited: set[str] = set()
    for task_id in graph:
        _visit_task(task_id, graph, visiting, visited, findings)
    return findings


def _visit_task(task_id, graph, visiting, visited, findings):
    if task_id in visiting:
        findings.append(Finding("task_cycle", "Task dependency graph contains a cycle.", task_id))
        return
    if task_id in visited:
        return
    visiting.add(task_id)
    for parent in graph.get(task_id, ()):
        if parent in graph:
            _visit_task(parent, graph, visiting, visited, findings)
    visiting.remove(task_id)
    visited.add(task_id)
