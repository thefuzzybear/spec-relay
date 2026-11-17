"""Independent planning reviews and append-only finding dispositions."""

from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Mapping, Sequence

from .errors import ValidationError
from .identity import context_identity_sha256, freeze_json


REVIEW_ROLES = (
    "scope_intent_comprehension", "implementation_integration", "tests_acceptance",
    "security_privacy", "data_contracts_compatibility",
)
PLANNING_REVIEW_ROLES = REVIEW_ROLES[:3]
CHECKPOINT_TYPES = frozenset({"planning_freeze", "task_candidate", "integration_milestone", "final_completion"})
FINDING_SEVERITIES = frozenset({"blocker", "major", "minor", "advisory"})
RESOLUTION_DISPOSITIONS = frozenset({"repair", "accept", "contest", "duplicate", "defer"})
REQUIRED_REVIEW_CHECKS = MappingProxyType({
    "scope_intent_comprehension": ("source_authority", "requirement_coverage"),
    "implementation_integration": ("interface_consistency", "dependency_coverage"),
    "tests_acceptance": ("acceptance_coverage", "negative_case_coverage"),
    "security_privacy": ("trust_boundaries", "authorization_coverage"),
    "data_contracts_compatibility": ("provenance", "compatibility_coverage"),
})


@dataclass(frozen=True)
class ReviewAssignment:
    role: str
    reviewer_id: str
    assignment_id: str

    def __post_init__(self):
        if self.role not in REVIEW_ROLES or not _text(self.reviewer_id) or not _text(self.assignment_id):
            raise ValidationError("Review assignments need one declared role and stable identities.")


@dataclass(frozen=True)
class PlanningFinding:
    finding_id: str
    role: str
    reviewer_id: str
    summary: str
    severity: str
    affected_record_ids: tuple[str, ...]
    criterion_ids: tuple[str, ...]
    evidence: tuple[str, ...]
    closure_condition: str
    content_sha256: str
    state: str = "open"
    linked_finding_ids: tuple[str, ...] = ()

    @classmethod
    def create(cls, *, role, reviewer_id, summary, severity, affected_record_ids=(),
               criterion_ids=(), evidence=(), closure_condition):
        if role not in REVIEW_ROLES or severity not in FINDING_SEVERITIES:
            raise ValidationError("A finding needs an assigned review role and declared severity.")
        records = _unique_text(affected_record_ids, "Affected record IDs")
        criteria = _unique_text(criterion_ids, "Finding criterion IDs")
        proofs = _unique_text(evidence, "Finding evidence")
        _require_text(summary, "Finding summary")
        _require_text(closure_condition, "Finding closure condition")
        _require_text(reviewer_id, "Finding reviewer")
        body = {
            "role": role, "reviewer_id": reviewer_id, "summary": summary,
            "severity": severity, "affected_record_ids": records,
            "criterion_ids": criteria, "evidence": proofs,
            "closure_condition": closure_condition,
        }
        digest = context_identity_sha256("review_content", body)
        return cls("F-" + digest[:20], role, reviewer_id, summary, severity, records,
                   criteria, proofs, closure_condition, digest)

    def __post_init__(self):
        if self.state != "open" or self.linked_finding_ids:
            raise ValidationError("Finding lifecycle and duplicate links require retained transitions.")
        object.__setattr__(self, "affected_record_ids", _unique_text(self.affected_record_ids, "Affected record IDs"))
        object.__setattr__(self, "criterion_ids", _unique_text(self.criterion_ids, "Finding criterion IDs"))
        object.__setattr__(self, "evidence", _unique_text(self.evidence, "Finding evidence"))
        object.__setattr__(self, "linked_finding_ids", _unique_text(self.linked_finding_ids, "Linked finding IDs"))
        _require_text(self.reviewer_id, "Finding reviewer")
        _require_text(self.summary, "Finding summary")
        _require_text(self.closure_condition, "Finding closure condition")
        if self.role not in REVIEW_ROLES or self.severity not in FINDING_SEVERITIES:
            raise ValidationError("A finding needs a declared review role and severity.")
        expected = context_identity_sha256("review_content", _finding_identity_body(self))
        if self.content_sha256 != expected or self.finding_id != "F-" + expected[:20]:
            raise ValidationError("Finding identity does not match its content.")


@dataclass(frozen=True)
class ReviewReport:
    assignment_id: str
    role: str
    reviewer_id: str
    reviewed_revision: int
    review_content_sha256: str
    rubric_complete: bool
    interpretation: str
    evidence: tuple[str, ...]
    omissions: tuple[str, ...]
    findings: tuple[PlanningFinding, ...]
    report_sha256: str
    rubric_results: Mapping[str, bool] = field(default_factory=dict)
    inspected_artifact_sha256s: tuple[str, ...] = ()

    @classmethod
    def create(cls, assignment: ReviewAssignment, *, revision: int, review_content_sha256: str,
               rubric_complete: bool, interpretation: str, evidence=(), omissions=(), findings=(),
               rubric_results=None, inspected_artifact_sha256s=()):
        if not isinstance(assignment, ReviewAssignment):
            raise ValidationError("A review report needs one declared assignment.")
        values = _validated_report_values(
            assignment.role, assignment.reviewer_id, revision, review_content_sha256,
            rubric_complete, interpretation, evidence, omissions, findings,
            rubric_results, inspected_artifact_sha256s,
        )
        evidence, omissions, findings, rubric_results, inspected = values
        body = {
            "assignment_id": assignment.assignment_id, "role": assignment.role,
            "reviewer_id": assignment.reviewer_id, "reviewed_revision": revision,
            "review_content_sha256": review_content_sha256,
            "rubric_complete": rubric_complete, "interpretation": interpretation,
            "evidence": evidence, "omissions": omissions,
            "findings": [item.content_sha256 for item in findings],
            "rubric_results": rubric_results, "inspected_artifact_sha256s": inspected,
        }
        digest = context_identity_sha256("review_content", body)
        return cls(assignment.assignment_id, assignment.role, assignment.reviewer_id,
                   revision, review_content_sha256, rubric_complete, interpretation,
                   evidence, omissions, findings, digest, rubric_results, inspected)

    def __post_init__(self):
        _require_text(self.assignment_id, "Review assignment ID")
        values = _validated_report_values(
            self.role, self.reviewer_id, self.reviewed_revision, self.review_content_sha256,
            self.rubric_complete, self.interpretation, self.evidence, self.omissions,
            self.findings, self.rubric_results, self.inspected_artifact_sha256s,
        )
        evidence, omissions, findings, rubric_results, inspected = values
        body = _report_identity_body(self, evidence, omissions, findings, rubric_results, inspected)
        if context_identity_sha256("review_content", body) != self.report_sha256:
            raise ValidationError("Review report identity does not match its content.")
        object.__setattr__(self, "evidence", evidence)
        object.__setattr__(self, "omissions", omissions)
        object.__setattr__(self, "findings", findings)
        object.__setattr__(self, "rubric_results", MappingProxyType(rubric_results))
        object.__setattr__(self, "inspected_artifact_sha256s", inspected)


def _validated_report_values(role, reviewer_id, revision, content_sha, complete,
                             interpretation, evidence, omissions, findings,
                             rubric_results, inspected):
    _validate_report_identity_fields(role, reviewer_id, revision, content_sha, complete, interpretation)
    evidence = _unique_text(evidence, "Review evidence")
    omissions = _unique_text(omissions, "Review omissions")
    rubric_results = _validate_report_rubric(role, complete, rubric_results, evidence, inspected)
    findings = _validate_report_findings(role, reviewer_id, findings)
    inspected = _unique_text(inspected, "Inspected artifact identities")
    return evidence, omissions, findings, rubric_results, inspected


def _validate_report_identity_fields(role, reviewer_id, revision, content_sha, complete, interpretation):
    if role not in REVIEW_ROLES or not _digest(content_sha):
        raise ValidationError("A review report must bind a supported role and content SHA.")
    if type(revision) is not int or revision < 0 or type(complete) is not bool:
        raise ValidationError("A review report needs a revision and boolean rubric result.")
    _require_text(reviewer_id, "Review reviewer")
    _require_text(interpretation, "Review interpretation")


def _validate_report_rubric(role, complete, results, evidence, inspected):
    rubric_results = dict(results or {})
    required = set(REQUIRED_REVIEW_CHECKS[role])
    _validate_report_rubric_keys(rubric_results, required)
    _validate_report_rubric_values(rubric_results)
    artifact_ids = _validate_inspected_artifacts(inspected)
    _validate_complete_report_rubric(complete, rubric_results, required, evidence, artifact_ids)
    return MappingProxyType(rubric_results)


def _validate_report_rubric_keys(rubric_results, required):
    if set(rubric_results) - required:
        raise ValidationError("Review rubric results must use the assigned role's closed checks.")


def _validate_report_rubric_values(rubric_results):
    if any(type(value) is not bool for value in rubric_results.values()):
        raise ValidationError("Review rubric results must contain booleans.")


def _validate_inspected_artifacts(inspected):
    artifact_ids = _unique_text(inspected, "Inspected artifact identities")
    if any(not _digest(item) for item in artifact_ids):
        raise ValidationError("Inspected artifacts must use full retained SHA-256 identities.")
    return artifact_ids


def _validate_complete_report_rubric(complete, rubric_results, required, evidence, artifact_ids):
    if complete and (set(rubric_results) != required or not all(rubric_results.values())
                     or not evidence or not artifact_ids):
        raise ValidationError("A complete report needs every role check and inspected evidence.")


def _validate_report_findings(role, reviewer_id, findings):
    values = tuple(findings)
    if any(not isinstance(item, PlanningFinding) or item.role != role
           or item.reviewer_id != reviewer_id for item in values):
        raise ValidationError("Review findings must preserve the assigned role and reviewer.")
    return values


@dataclass(frozen=True)
class ReviewCheckpoint:
    checkpoint_id: str
    kind: str
    revision: int
    review_content_sha256: str
    candidate_author: str
    assignments: tuple[ReviewAssignment, ...]
    reports: tuple[ReviewReport, ...] = ()

    def __post_init__(self):
        _validate_checkpoint_header(self.kind, self.checkpoint_id, self.revision,
                                    self.review_content_sha256, self.candidate_author)
        assignments = _validated_checkpoint_assignments(self.assignments, self.candidate_author)
        object.__setattr__(self, "assignments", assignments)
        object.__setattr__(self, "reports", _validated_checkpoint_reports(
            self.reports, assignments, self.revision, self.review_content_sha256,
        ))

    @classmethod
    def start(cls, *, checkpoint_id, kind, revision, review_content_sha256,
              candidate_author, assignments):
        return cls(checkpoint_id, kind, revision, review_content_sha256,
                   candidate_author, tuple(assignments))

    @property
    def coverage(self) -> Mapping[str, bool]:
        reports = {item.role: item for item in self.reports}
        return MappingProxyType({role: _checkpoint_role_coverage(self, reports, role)
                                 for role in REVIEW_ROLES})

    @property
    def report_set_sha256(self):
        return context_identity_sha256("review_content", {
            "checkpoint_id": self.checkpoint_id, "kind": self.kind,
            "revision": self.revision, "review_content_sha256": self.review_content_sha256,
            "assignments": [{"role": item.role, "reviewer_id": item.reviewer_id,
                             "assignment_id": item.assignment_id} for item in self.assignments],
            "reports": sorted(item.report_sha256 for item in self.reports),
        })

    @property
    def complete(self):
        return all(self.coverage.values())

    @property
    def findings(self):
        return tuple(item for report in self.reports for item in report.findings)

    def record(self, report: ReviewReport):
        _validate_report_checkpoint_binding(report, self.assignments, self.revision,
                                            self.review_content_sha256)
        prior = _prior_assignment_report(self.reports, report)
        if prior == report:
            return self
        if prior is not None:
            raise ValidationError("A checkpoint assignment cannot replace its original report.")
        return replace(self, reports=(*self.reports, report))


def _prior_assignment_report(reports, report):
    return next((item for item in reports if item.assignment_id == report.assignment_id), None)


def _validate_checkpoint_header(kind, checkpoint_id, revision, content_sha, candidate_author):
    _validate_checkpoint_kind_and_id(kind, checkpoint_id)
    _validate_checkpoint_revision(revision, content_sha)
    _require_text(candidate_author, "Checkpoint candidate author")


def _validate_checkpoint_kind_and_id(kind, checkpoint_id):
    if kind not in CHECKPOINT_TYPES or not _text(checkpoint_id):
        raise ValidationError("Review checkpoints need a stable ID and supported type.")


def _validate_checkpoint_revision(revision, content_sha):
    if type(revision) is not int or revision < 0 or not _digest(content_sha):
        raise ValidationError("Review checkpoints must pin one exact planning revision.")


def _validated_checkpoint_assignments(assignments, candidate_author):
    values = tuple(assignments)
    if any(not isinstance(item, ReviewAssignment) for item in values):
        raise ValidationError("Checkpoint assignments must use typed reviewer identities.")
    if len(values) != 5 or {item.role for item in values} != set(REVIEW_ROLES):
        raise ValidationError("A checkpoint needs five distinct assignments with all five roles.")
    if len({item.reviewer_id for item in values}) != 5 or len({item.assignment_id for item in values}) != 5:
        raise ValidationError("Checkpoint reviewers and assignment IDs must be independent.")
    if candidate_author in {item.reviewer_id for item in values}:
        raise ValidationError("The candidate author cannot review the same checkpoint.")
    return values


def _validated_checkpoint_reports(reports, assignments, revision, content_sha):
    values = tuple(reports)
    if len({item.assignment_id for item in values if isinstance(item, ReviewReport)}) != len(values):
        raise ValidationError("A checkpoint cannot replace an original reviewer report.")
    for report in values:
        _validate_report_checkpoint_binding(report, assignments, revision, content_sha)
    return values


def _validate_report_checkpoint_binding(report, assignments, revision, content_sha):
    if not isinstance(report, ReviewReport):
        raise ValidationError("A checkpoint report must use a typed review report.")
    assignment = next((item for item in assignments if item.assignment_id == report.assignment_id), None)
    if assignment is None or (report.role, report.reviewer_id) != (assignment.role, assignment.reviewer_id):
        raise ValidationError("The report does not match a checkpoint assignment.")
    if (report.reviewed_revision, report.review_content_sha256) != (revision, content_sha):
        raise ValidationError("The report does not bind the pinned checkpoint input.")


def _report_covers_checkpoint(report):
    # Checkpoint and report constructors already bind identities and complete-report evidence.
    return report.rubric_complete and not report.omissions


def _checkpoint_role_coverage(checkpoint, reports, role):
    report = reports.get(role)
    if report is None:
        return False
    return _report_covers_checkpoint(report)


@dataclass(frozen=True)
class FindingDisposition:
    finding_id: str
    disposition: str
    actor_id: str
    evidence: tuple[str, ...]
    authority_ref: str
    input_sha256: str
    adjudicator_id: str | None = None
    event_sha256: str = ""
    finding_sha256: str = ""
    duplicate_of: str | None = None
    repair_author_id: str | None = None

    @classmethod
    def create(cls, finding: PlanningFinding, *, disposition, actor_id, evidence,
               authority_ref, input_sha256, adjudicator_id=None,
                checkpoint: ReviewCheckpoint | None = None, repair_author_id: str | None = None,
               duplicate_of: PlanningFinding | None = None):
        proofs, duplicate_id = _validate_disposition_request(
            finding, disposition, actor_id, evidence, authority_ref, input_sha256,
            adjudicator_id, checkpoint, repair_author_id, duplicate_of,
        )
        body = {"finding_id": finding.finding_id, "disposition": disposition,
                "actor_id": actor_id, "evidence": proofs, "authority_ref": authority_ref,
                "input_sha256": input_sha256, "adjudicator_id": adjudicator_id,
                "finding_sha256": finding.content_sha256,
                "duplicate_of": duplicate_id,
                "repair_author_id": repair_author_id}
        return cls(finding.finding_id, disposition, actor_id, proofs, authority_ref,
                   input_sha256, adjudicator_id,
                   context_identity_sha256("review_content", body), finding.content_sha256,
                   duplicate_id, repair_author_id)

    def __post_init__(self):
        evidence = _validated_disposition_value(self)
        body = _disposition_identity_body(self, evidence)
        if context_identity_sha256("review_content", body) != self.event_sha256:
            raise ValidationError("Disposition identity does not match its content.")
        object.__setattr__(self, "evidence", evidence)


def _validate_disposition_request(finding, action, actor, evidence, authority, input_sha,
                                  adjudicator, checkpoint, repair_author, duplicate):
    if not isinstance(finding, PlanningFinding):
        raise ValidationError("A disposition needs one retained typed finding.")
    proofs = _validate_disposition_common(action, actor, evidence, authority, input_sha)
    _validate_disposition_adjudicator(action, finding, adjudicator, checkpoint)
    duplicate_id = _validate_disposition_action(action, finding, actor, repair_author, duplicate)
    if checkpoint is not None and action == "repair" and actor == checkpoint.candidate_author:
        raise ValidationError("The candidate author cannot approve their own material repair.")
    return proofs, duplicate_id


def _validate_disposition_common(action, actor, evidence, authority, input_sha):
    if action not in RESOLUTION_DISPOSITIONS:
        raise ValidationError("Finding disposition is not supported.")
    proofs = _unique_text(evidence, "Disposition evidence")
    if not proofs:
        raise ValidationError("A finding disposition needs evidence.")
    _require_text(actor, "Disposition actor")
    _require_text(authority, "Decision authority")
    if not _digest(input_sha):
        raise ValidationError("A finding disposition must pin its exact input SHA.")
    return proofs


def _validate_disposition_adjudicator(action, finding, adjudicator, checkpoint):
    _validate_adjudicator_required(action, checkpoint, adjudicator)
    _validate_adjudicator_independence(adjudicator, finding, checkpoint)


def _validate_adjudicator_required(action, checkpoint, adjudicator):
    if action in {"contest", "accept"} and checkpoint is None:
        raise ValidationError("A finding dispute needs its pinned review checkpoint.")
    if action in {"contest", "accept"} and not _text(adjudicator):
        raise ValidationError("A contested or accepted finding needs an independent adjudicator.")


def _validate_adjudicator_independence(adjudicator, finding, checkpoint):
    panel = () if checkpoint is None else tuple(item.reviewer_id for item in checkpoint.assignments)
    candidate = None if checkpoint is None else checkpoint.candidate_author
    if (adjudicator in panel or adjudicator == finding.reviewer_id
            or (checkpoint is not None and adjudicator == candidate)):
        raise ValidationError("An independent adjudicator must be outside the panel and candidate authors.")


def _validate_disposition_action(action, finding, actor, repair_author, duplicate):
    if action == "repair":
        _require_text(repair_author, "Repair author")
        if actor == repair_author:
            raise ValidationError("A repair author cannot adjudicate the repair outcome.")
    elif repair_author is not None:
        raise ValidationError("Only a repair disposition may retain a repair author.")
    if action == "duplicate":
        if not isinstance(duplicate, PlanningFinding) or duplicate.finding_id == finding.finding_id:
            raise ValidationError("A duplicate disposition must identify a distinct original finding.")
        return duplicate.finding_id
    if duplicate is not None:
        raise ValidationError("Only a duplicate disposition may link an original finding.")
    return None


def _validated_disposition_value(value):
    _validate_disposition_value_header(value)
    _validate_disposition_value_links(value)
    _validate_disposition_value_identity(value)
    return _validate_disposition_value_evidence(value.evidence)


def _validate_disposition_value_identity(value):
    _require_text(value.finding_id, "Disposition finding ID")
    _require_text(value.actor_id, "Disposition actor")
    _require_text(value.authority_ref, "Disposition authority")


def _validate_disposition_value_evidence(evidence):
    values = _unique_text(evidence, "Disposition evidence")
    if not values:
        raise ValidationError("A finding disposition needs evidence.")
    return values


def _validate_disposition_value_header(value):
    if value.disposition not in RESOLUTION_DISPOSITIONS or not _digest(value.input_sha256):
        raise ValidationError("A finding disposition needs a supported action and exact input SHA.")
    if not _digest(value.finding_sha256):
        raise ValidationError("A disposition must bind the exact immutable finding identity.")


def _validate_disposition_value_links(value):
    _validate_duplicate_disposition_link(value)
    _validate_repair_disposition_link(value)
    _validate_adjudicator_disposition_link(value)


def _validate_duplicate_disposition_link(value):
    if (value.disposition == "duplicate") != _text(value.duplicate_of):
        raise ValidationError("Duplicate disposition links must match the action type.")


def _validate_repair_disposition_link(value):
    if (value.disposition == "repair") != _text(value.repair_author_id):
        raise ValidationError("Repair dispositions must retain the repair author identity.")
    if value.disposition == "repair" and value.actor_id == value.repair_author_id:
        raise ValidationError("A repair author cannot adjudicate the repair outcome.")


def _validate_adjudicator_disposition_link(value):
    if value.disposition in {"contest", "accept"} and not _text(value.adjudicator_id):
        raise ValidationError("A contested or accepted finding needs an independent adjudicator.")


def _disposition_identity_body(value, evidence):
    return {"finding_id": value.finding_id, "disposition": value.disposition,
            "actor_id": value.actor_id, "evidence": evidence,
            "authority_ref": value.authority_ref, "input_sha256": value.input_sha256,
            "adjudicator_id": value.adjudicator_id,
            "finding_sha256": value.finding_sha256,
            "duplicate_of": value.duplicate_of,
            "repair_author_id": value.repair_author_id}


@dataclass(frozen=True)
class FindingReopening:
    finding_id: str
    prior_disposition_sha256: str
    reason: str
    evidence: tuple[str, ...]
    affected_gate_ids: tuple[str, ...]
    event_sha256: str

    @classmethod
    def create(cls, finding, disposition: FindingDisposition, *, reason,
               evidence, affected_gate_ids):
        proofs, gates = _validated_reopening_request(finding, disposition, reason, evidence, affected_gate_ids)
        body = {"finding_id": finding.finding_id, "prior_disposition_sha256": disposition.event_sha256,
                "reason": reason, "new_evidence": proofs, "affected_gate_ids": gates}
        return cls(finding.finding_id, disposition.event_sha256, reason, proofs, gates,
                   context_identity_sha256("review_content", body))

    def __post_init__(self):
        proofs, gates = _validated_reopening_value(self)
        body = _reopening_identity_body(self, proofs, gates)
        if context_identity_sha256("review_content", body) != self.event_sha256:
            raise ValidationError("Reopening identity does not match its content.")
        object.__setattr__(self, "evidence", proofs)
        object.__setattr__(self, "affected_gate_ids", gates)


def _validated_reopening_request(finding, disposition, reason, evidence, affected_gates):
    if not isinstance(finding, FindingLifecycleState) or finding.state != "resolved":
        raise ValidationError("Only a resolved finding can be reopened.")
    if (not isinstance(disposition, FindingDisposition)
            or disposition.finding_id != finding.finding_id
            or disposition.disposition not in {"repair", "accept", "contest"}):
        raise ValidationError("Reopening must bind the current resolved disposition.")
    _require_text(reason, "Reopening reason")
    proofs = _unique_text(evidence, "Reopening evidence")
    prior_evidence = set(finding.prior_evidence) | set(finding.finding.evidence) | set(disposition.evidence)
    if not proofs or not (set(proofs) - prior_evidence):
        raise ValidationError("A finding can reopen only with new evidence.")
    gates = _unique_text(affected_gates, "Affected gate IDs")
    if not gates:
        raise ValidationError("A reopening needs an affected gate.")
    return proofs, gates


def _validated_reopening_value(value):
    _require_text(value.finding_id, "Reopened finding ID")
    _require_text(value.reason, "Reopening reason")
    proofs = _unique_text(value.evidence, "Reopening evidence")
    gates = _unique_text(value.affected_gate_ids, "Affected gate IDs")
    if not proofs or not gates:
        raise ValidationError("A reopening needs new evidence and an affected gate.")
    if not _digest(value.prior_disposition_sha256) or not _digest(value.event_sha256):
        raise ValidationError("A reopening needs full prior and current event identities.")
    return proofs, gates


def _reopening_identity_body(value, proofs, gates):
    return {"finding_id": value.finding_id,
            "prior_disposition_sha256": value.prior_disposition_sha256,
            "reason": value.reason, "new_evidence": proofs,
            "affected_gate_ids": gates}


@dataclass(frozen=True)
class ReviewConflict:
    conflict_id: str
    finding_ids: tuple[str, ...]
    proposition: str
    conflict_type: str
    evidence: tuple[str, ...]
    content_sha256: str

    @classmethod
    def create(cls, *, findings, proposition, conflict_type, evidence):
        findings = tuple(findings)
        if not all(isinstance(item, PlanningFinding) for item in findings):
            raise ValidationError("A review conflict must link typed findings.")
        finding_ids = tuple(sorted({item.finding_id for item in findings}))
        finding_ids, proofs = _validate_conflict_fields(finding_ids, proposition, conflict_type, evidence)
        body = _conflict_identity_body(finding_ids, proposition, conflict_type, proofs)
        digest = context_identity_sha256("review_content", body)
        return cls("C-" + digest[:20], finding_ids, proposition,
                   conflict_type, proofs, digest)

    def __post_init__(self):
        finding_ids, evidence = _validate_conflict_fields(
            self.finding_ids, self.proposition, self.conflict_type, self.evidence,
        )
        body = _conflict_identity_body(finding_ids, self.proposition, self.conflict_type, evidence)
        expected = context_identity_sha256("review_content", body)
        if self.content_sha256 != expected or self.conflict_id != "C-" + expected[:20]:
            raise ValidationError("Conflict identity does not match its content.")
        object.__setattr__(self, "finding_ids", finding_ids)
        object.__setattr__(self, "evidence", evidence)


def _conflict_identity_body(finding_ids, proposition, conflict_type, evidence):
    return {"finding_ids": finding_ids, "proposition": proposition,
            "conflict_type": conflict_type, "evidence": evidence}


def _validate_conflict_fields(finding_ids, proposition, conflict_type, evidence):
    values = _unique_text(finding_ids, "Conflict finding IDs")
    if values != tuple(sorted(values)) or len(values) < 2:
        raise ValidationError("A conflict must link at least two findings in stable order.")
    _require_text(proposition, "Disputed proposition")
    if conflict_type not in {"fact", "interpretation", "design_tradeoff", "authority", "acceptance"}:
        raise ValidationError("A review conflict needs a declared conflict type.")
    proofs = _unique_text(evidence, "Conflict evidence")
    if not proofs:
        raise ValidationError("A review conflict needs supporting evidence.")
    return values, proofs


@dataclass(frozen=True)
class FindingLifecycleState:
    finding: PlanningFinding
    state: str = "open"
    prior_disposition_sha256: str | None = None
    duplicate_of: str | None = None
    reopening_sha256: str | None = None
    prior_evidence: tuple[str, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "prior_evidence", _validate_lifecycle_state(self))

    @property
    def finding_id(self):
        return self.finding.finding_id


def _validate_lifecycle_state(value):
    if not isinstance(value.finding, PlanningFinding) or value.state not in {"open", "resolved", "reopened", "superseded"}:
        raise ValidationError("A lifecycle state must derive from one retained finding.")
    evidence = _unique_text(value.prior_evidence, "Lifecycle evidence")
    _validate_lifecycle_identities(value)
    return evidence


def _validate_lifecycle_identities(value):
    if value.state == "open":
        _validate_open_lifecycle(value)
        return
    _validate_closed_lifecycle(value)


def _validate_open_lifecycle(value):
    if any((value.prior_disposition_sha256, value.duplicate_of,
            value.reopening_sha256, value.prior_evidence)):
        raise ValidationError("An open finding cannot claim prior lifecycle events.")


def _validate_closed_lifecycle(value):
    if not _digest(value.prior_disposition_sha256):
        raise ValidationError("A closed or reopened finding must retain its disposition identity.")
    if value.state == "resolved":
        _validate_resolved_lifecycle(value)
    elif value.state == "reopened":
        _validate_reopened_lifecycle(value)
    elif value.state == "superseded":
        _validate_superseded_lifecycle(value)


def _validate_resolved_lifecycle(value):
    if value.duplicate_of is not None or value.reopening_sha256 is not None:
        raise ValidationError("A resolved finding cannot claim duplicate or reopening events.")


def _validate_reopened_lifecycle(value):
    if not _digest(value.reopening_sha256) or value.duplicate_of is not None:
        raise ValidationError("A reopened finding must retain its reopening identity.")


def _validate_superseded_lifecycle(value):
    _require_text(value.duplicate_of, "Superseded finding link")
    if value.reopening_sha256 is not None:
        raise ValidationError("A superseded finding cannot claim a reopening event.")


def apply_disposition(finding: PlanningFinding | FindingLifecycleState,
                      disposition: FindingDisposition) -> FindingLifecycleState:
    """Apply one evidence-backed disposition without deleting its original record."""
    lifecycle = finding if isinstance(finding, FindingLifecycleState) else FindingLifecycleState(finding)
    current = lifecycle.finding
    if (disposition.finding_id != current.finding_id
            or disposition.finding_sha256 != current.content_sha256
            or lifecycle.state not in {"open", "reopened"}):
        raise ValidationError("A disposition must apply to the current open finding.")
    if disposition.disposition == "defer":
        return lifecycle
    state = "superseded" if disposition.disposition == "duplicate" else "resolved"
    return FindingLifecycleState(current, state, disposition.event_sha256,
                                 disposition.duplicate_of, prior_evidence=disposition.evidence)


def _unique_text(values: Sequence[str], label: str) -> tuple[str, ...]:
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
        raise ValidationError(f"{label} must be a list of text values.")
    result = tuple(values)
    if any(not _text(item) for item in result) or len(set(result)) != len(result):
        raise ValidationError(f"{label} must contain unique non-empty text values.")
    return result


def _require_text(value, label):
    if not _text(value):
        raise ValidationError(f"{label} must be non-empty text.")


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _report_identity_body(report, evidence, omissions, findings, rubric_results=None, inspected=None):
    return {
        "assignment_id": report.assignment_id, "role": report.role,
        "reviewer_id": report.reviewer_id, "reviewed_revision": report.reviewed_revision,
        "review_content_sha256": report.review_content_sha256,
        "rubric_complete": report.rubric_complete, "interpretation": report.interpretation,
        "evidence": evidence, "omissions": omissions,
        "findings": [item.content_sha256 for item in findings],
        "rubric_results": dict(report.rubric_results if rubric_results is None else rubric_results),
        "inspected_artifact_sha256s": report.inspected_artifact_sha256s if inspected is None else inspected,
    }


def _finding_identity_body(finding):
    return {
        "role": finding.role, "reviewer_id": finding.reviewer_id,
        "summary": finding.summary, "severity": finding.severity,
        "affected_record_ids": finding.affected_record_ids,
        "criterion_ids": finding.criterion_ids, "evidence": finding.evidence,
        "closure_condition": finding.closure_condition,
    }
