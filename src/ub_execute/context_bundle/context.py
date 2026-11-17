"""Deterministic task context packets with exact references and explicit overflow."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence
import hashlib
import re

from .errors import ValidationError
from .identity import CanonicalRecord, RecordRef, canonical_json, freeze_json, json_value, sha256_bytes
from .history import RuntimeHistory
from .planning import PlanningSnapshot
from .retrieval import RetrievalNamespaceV1, RetrievalResultV1


_PART_NAMES = tuple(f"part_{index}" for index in range(1, 9))
_PART_TITLES = (
    "Task intent and boundaries", "Requirements and acceptance criteria",
    "Governing concepts and contracts", "Workflows and failure behavior",
    "Dependencies and repository anchors", "Checks and required evidence",
    "Open questions and unsupported capabilities", "Ranked supporting context",
)
_KINDS_BY_PART = {
    "part_1": {"task"},
    "part_2": {"source", "requirement", "acceptance_criterion", "scenario", "user_journey"},
    "part_3": {"domain_concept", "decision", "constraint", "contract", "policy", "authority"},
    "part_4": {"workflow", "component"},
    "part_5": {"repository_anchor"},
    "part_6": set(),
    "part_7": {"open_question"},
    "part_8": set(),
}


@dataclass(frozen=True)
class ContextDeliveryPolicyV1:
    page_bytes: int = 64 * 1024
    max_pages: int = 32
    max_supporting_records: int = 20

    def __post_init__(self):
        if (type(self.page_bytes) is not int or self.page_bytes < 1024
                or type(self.max_pages) is not int or not 1 <= self.max_pages <= 1024
                or type(self.max_supporting_records) is not int
                or not 0 <= self.max_supporting_records <= 1024):
            raise ValidationError("Context delivery policy needs finite positive bounds.")


@dataclass(frozen=True)
class ContextPageV1:
    index: int
    content: Mapping[str, object]
    content_sha256: str
    continuation_token: str | None
    byte_length: int

    def __post_init__(self):
        content = freeze_json(self.content)
        if (type(self.index) is not int or self.index < 0 or not isinstance(content, Mapping)
                or not _digest(self.content_sha256) or self.byte_length != len(canonical_json(content))
                or sha256_bytes(canonical_json(content)) != self.content_sha256):
            raise ValidationError("Context page identity must match its immutable canonical content.")
        object.__setattr__(self, "content", content)


@dataclass(frozen=True)
class TaskBriefingV1:
    task_id: str
    plan_revision: int
    plan_sha256: str
    packet_sha256: str
    record_refs: tuple[RecordRef, ...]
    required_record_ids: tuple[str, ...]
    part_names: tuple[str, ...]
    pages: tuple[ContextPageV1, ...]
    total_pages: int
    page_commitments: tuple[tuple[str, tuple[RecordRef, ...]], ...]
    retrieval_mode: str
    overflow: bool
    continuation_refs: tuple[RecordRef, ...]
    coverage_gaps: tuple[str, ...]
    required_complete: bool

    def __post_init__(self):
        if (not _text(self.task_id) or type(self.plan_revision) is not int or self.plan_revision < 0
                or not _digest(self.plan_sha256) or not _digest(self.packet_sha256)):
            raise ValidationError("Task briefing must retain its exact task, plan, and packet identities.")
        if self.retrieval_mode not in {"exact_only", "lexical_only", "hybrid"}:
            raise ValidationError("Task briefing must name its supported retrieval mode.")
        if self.required_complete and (self.continuation_refs or self.coverage_gaps):
            raise ValidationError("A complete task briefing cannot contain missing required context.")
        if self.total_pages < len(self.pages) or self.total_pages < 1:
            raise ValidationError("Task briefing total page count must include every delivered page.")
        if (len({item.id for item in self.record_refs}) != len(self.record_refs)
                or not set(self.required_record_ids).issubset({item.id for item in self.record_refs})
                or any(not _digest(item[0]) or not all(isinstance(ref, RecordRef) for ref in item[1])
                       for item in self.page_commitments)):
            raise ValidationError("Task briefing references and continuation commitments must be exact.")
        if len(self.page_commitments) != self.total_pages:
            raise ValidationError("Task briefing must retain every exact continuation page commitment.")
        if self.overflow != bool(self.continuation_refs or any(page.continuation_token for page in self.pages)):
            raise ValidationError("Task briefing overflow must match its continuation state.")


@dataclass(frozen=True)
class ContextSearchResultV1:
    mode: str
    query: str
    results: tuple["ContextSearchHitV1", ...]


@dataclass(frozen=True)
class ContextSearchHitV1:
    reference: RecordRef
    score: int
    excerpt: str


@dataclass(frozen=True)
class ContextReadinessV1:
    ready: bool
    blockers: tuple[str, ...]
    delivered_page_indexes: tuple[int, ...]
    required_page_indexes: tuple[int, ...]


def build_task_briefing(
    snapshot: PlanningSnapshot,
    task_id: str,
    *,
    revision_sha256: str,
    policy: ContextDeliveryPolicyV1 | None = None,
    query: str | None = None,
    retrieval_result: RetrievalResultV1 | None = None,
    retrieval_namespace: RetrievalNamespaceV1 | None = None,
    retrieval_generation_id: str | None = None,
) -> TaskBriefingV1:
    """Resolve mandatory task context before deterministic lexical support."""
    if not isinstance(snapshot, PlanningSnapshot) or not _text(task_id) or not _digest(revision_sha256):
        raise ValidationError("Task context requires a frozen planning snapshot and exact revision SHA.")
    policy = policy or ContextDeliveryPolicyV1()
    if not isinstance(policy, ContextDeliveryPolicyV1):
        raise ValidationError("Task context needs the typed bounded delivery policy.")
    by_id = {record.id: record for record in snapshot.records}
    task = by_id.get(task_id)
    if task is None or task.kind != "task":
        raise ValidationError("Task context must target an exact task in the frozen plan.")
    required_ids = _mandatory_closure(snapshot, task, by_id)
    required_records = [by_id[record_id] for record_id in required_ids]
    lexical_support = _rank_supporting_records(
        task, query if query is not None else _task_query(task),
        [record for record in snapshot.records if record.id not in required_ids],
        policy.max_supporting_records,
    )
    retrieval_evidence = []
    if retrieval_result is not None:
        if (not isinstance(retrieval_result, RetrievalResultV1)
                or retrieval_namespace is None or retrieval_generation_id is None
                or retrieval_result.namespace != retrieval_namespace
                or retrieval_result.generation_id != retrieval_generation_id):
            raise ValidationError("Retrieved task context must match its exact authorized namespace and generation.")
        if retrieval_result.retrieval_mode not in {"hybrid", "lexical_only", "exact_only"}:
            raise ValidationError("Retrieved task context must name a supported retrieval mode.")
        for hit in retrieval_result.hits:
            indexed = hit.record
            planned = by_id.get(indexed.ref.id)
            if planned is None or planned.reference() != indexed.ref:
                raise ValidationError("Retrieved task support must bind to an exact record in this plan snapshot.")
            if planned.id not in required_ids and planned not in lexical_support:
                lexical_support.append(planned)
            retrieval_evidence.append({
                "ref": indexed.ref.to_mapping(), "source_revision": indexed.source_revision,
                "source_state": indexed.source_state, "authority": indexed.authority,
                "source_anchor": indexed.source_anchor, "chunk_sha256": indexed.content_sha256,
                "exact_rank": hit.exact_rank, "lexical_rank": hit.lexical_rank,
                "dense_rank": hit.dense_rank, "dense_score": hit.dense_score,
                "rank_score": hit.rank_score,
            })
        lexical_support = lexical_support[:policy.max_supporting_records]
    supporting = lexical_support
    selected = required_records + supporting
    refs = tuple(record.reference() for record in sorted(selected, key=lambda item: item.id))
    required_refs = tuple(by_id[record_id].reference() for record_id in sorted(required_ids))
    parts = _sections(snapshot, task, required_ids, supporting, by_id)
    evidence_by_id = {item["ref"]["id"]: item for item in retrieval_evidence}
    for section in parts:
        if section["name"] == "part_8":
            for row in section["records"]:
                evidence = evidence_by_id.get(row["reference"]["id"])
                if evidence is not None:
                    row["retrieval_evidence"] = evidence
    packet_body = {
        "schema": "spec-relay-task-briefing-v1", "task_id": task_id,
        "plan_revision": snapshot.revision, "plan_sha256": revision_sha256,
        "planning_content_sha256": snapshot.review_content_sha256,
        "part_names": list(_PART_NAMES), "sections": parts,
        "retrieval_policy": (retrieval_result.retrieval_policy_id
                             if retrieval_result is not None else "snapshot-lexical-v1"),
        "retrieval_profile_sha256": (retrieval_result.profile_sha256
                                     if retrieval_result is not None else None),
        "retrieval_generation_id": (retrieval_result.generation_id
                                    if retrieval_result is not None else None),
        "retrieval_semantic_state": (retrieval_result.semantic_state
                                     if retrieval_result is not None else "unsupported"),
        "retrieval_evidence": retrieval_evidence,
        "supporting_limit": policy.max_supporting_records,
        "required_record_refs": [ref.to_mapping() for ref in required_refs],
        "supporting_record_refs": [record.reference().to_mapping() for record in supporting],
        "retrieval_mode": (retrieval_result.retrieval_mode if retrieval_result is not None
                            else ("lexical_only" if supporting else "exact_only")),
        "target_inputs": json_value(snapshot.target_inputs),
    }
    packet_sha = sha256_bytes(canonical_json(packet_body))
    complete_pages = _paginate(packet_body, packet_sha, ContextDeliveryPolicyV1(
        page_bytes=policy.page_bytes, max_pages=1024,
        max_supporting_records=policy.max_supporting_records,
    ))
    pages = complete_pages[:policy.max_pages]
    all_in_pages = {ref.id for page in pages for ref in _page_refs(page)}
    continuation_refs = tuple(ref for ref in refs if ref.id not in all_in_pages)
    gaps = () if not continuation_refs else ("required_context_budget_exceeded",)
    # A page cap never converts an omitted required record into complete delivery.
    required_complete = not any(ref.id in {item.id for item in continuation_refs} for ref in required_refs)
    return TaskBriefingV1(
        task_id, snapshot.revision, revision_sha256, packet_sha, refs,
        tuple(sorted(required_ids)), _PART_NAMES, pages, len(complete_pages),
        tuple((page.content_sha256, _page_refs(page)) for page in complete_pages),
        packet_body["retrieval_mode"],
        len(complete_pages) > 1 or bool(continuation_refs),
        continuation_refs, gaps, required_complete,
    )


def continue_task_briefing(
    snapshot: PlanningSnapshot,
    task_id: str,
    *,
    revision_sha256: str,
    packet_sha256: str,
    page_index: int,
    policy: ContextDeliveryPolicyV1 | None = None,
) -> ContextPageV1:
    """Rebuild one stable continuation page from the unchanged source snapshot."""
    bounded_policy = policy or ContextDeliveryPolicyV1()
    packet = build_task_briefing(
        snapshot, task_id, revision_sha256=revision_sha256,
        policy=ContextDeliveryPolicyV1(
            page_bytes=bounded_policy.page_bytes, max_pages=1024,
            max_supporting_records=bounded_policy.max_supporting_records,
        ),
    )
    if packet.packet_sha256 != packet_sha256:
        raise ValidationError("Task context continuation does not match its original packet digest.")
    if type(page_index) is not int or not 0 <= page_index < len(packet.pages):
        raise ValidationError("Task context continuation page index is not in the exact packet.")
    return packet.pages[page_index]


def exact_context_read(snapshot: PlanningSnapshot, reference: RecordRef) -> CanonicalRecord:
    """Read only the exact ID, revision, kind, schema, and content identity."""
    if not isinstance(reference, RecordRef):
        raise ValidationError("Exact context reads require a pinned record reference.")
    record = next((item for item in snapshot.records if item.id == reference.id), None)
    if record is None or record.reference() != reference:
        raise ValidationError("Context read does not match the exact pinned reference.")
    return record


def context_search(snapshot: PlanningSnapshot, query: str, *, limit: int = 20) -> ContextSearchResultV1:
    """Search only the supplied snapshot using stable lexical overlap scoring."""
    if not isinstance(snapshot, PlanningSnapshot) or not _text(query):
        raise ValidationError("Context search needs one authorized snapshot and a non-empty query.")
    if type(limit) is not int or not 1 <= limit <= 1024:
        raise ValidationError("Context search limit must be within the supported finite range.")
    tokens = set(_tokens(query))
    hits = []
    for record in snapshot.records:
        body = canonical_json(json_value(record.body)).decode("utf-8")
        content_tokens = set(_tokens(record.id + " " + record.kind + " " + body))
        score = len(tokens & content_tokens)
        if score:
            hits.append(ContextSearchHitV1(record.reference(), score, _excerpt(body)))
    hits.sort(key=lambda item: (-item.score, item.reference.id, item.reference.revision,
                                item.reference.content_sha256))
    return ContextSearchResultV1("lexical_only", query, tuple(hits[:limit]))


def context_readiness(
    packet: TaskBriefingV1,
    *,
    history: RuntimeHistory,
    semantic_required: bool = False,
    semantic_state: str = "unavailable",
    unresolved_questions: Sequence[str] = (),
    stale_fact_ids: Sequence[str] = (),
) -> ContextReadinessV1:
    if not isinstance(packet, TaskBriefingV1):
        raise ValidationError("Context readiness requires a typed task briefing.")
    if type(semantic_required) is not bool:
        raise ValidationError("Semantic retrieval requiredness must be an explicit boolean.")
    if semantic_state not in {"unavailable", "indexing", "stale", "unsupported", "ready"}:
        raise ValidationError("Semantic retrieval state must use a supported explicit value.")
    if not isinstance(history, RuntimeHistory):
        raise ValidationError("Context readiness reads durable delivery evidence from the run history.")
    delivered = _verified_delivered_pages(packet, history)
    required = tuple(range(packet.total_pages))
    blockers = []
    if delivered != required:
        blockers.append("context_delivery:incomplete")
    if not packet.required_complete or packet.coverage_gaps:
        blockers.extend(f"context:{gap}" for gap in packet.coverage_gaps or ("required_context_incomplete",))
    if semantic_required and semantic_state != "ready":
        blockers.append(f"semantic_retrieval:{semantic_state}")
    blockers.extend(f"open_question:{_text_or_unknown(value)}" for value in unresolved_questions)
    blockers.extend(f"stale_fact:{_text_or_unknown(value)}" for value in stale_fact_ids)
    return ContextReadinessV1(not blockers, tuple(sorted(set(blockers))), delivered, required)


def record_context_page_supplied(
    history: RuntimeHistory,
    packet: TaskBriefingV1,
    page: ContextPageV1,
) -> int:
    """Record exact delivered content revisions for a dispatch or review."""
    if not isinstance(history, RuntimeHistory) or not isinstance(packet, TaskBriefingV1):
        raise ValidationError("Context delivery needs the durable run history and exact task packet.")
    _validate_page_commitment(packet, page)
    head = history.store.read_head(history.stream)
    revision = 0 if head is None else head.revision
    payload = {
        "schema": "task-context-supplied-v1", "task_id": packet.task_id,
        "plan_revision": packet.plan_revision, "plan_sha256": packet.plan_sha256,
        "packet_sha256": packet.packet_sha256, "page_index": page.index,
        "page_sha256": page.content_sha256,
        "record_refs": [item.to_mapping() for item in _page_refs(page)],
    }
    return history.append(
        "context_packet_supplied", payload, expected_revision=revision,
        idempotency_key=f"context-page:{packet.packet_sha256}:{page.index}",
    )


def _verified_delivered_pages(packet, history):
    head = history.store.read_head(history.stream)
    if head is None:
        return ()
    events = history.traverse(target_revision=head.revision).events
    delivered = {}
    for event in events:
        payload = event.payload
        if not isinstance(payload, Mapping) or payload.get("schema") != "task-context-supplied-v1":
            continue
        if payload.get("packet_sha256") != packet.packet_sha256:
            continue
        page_index = payload.get("page_index")
        if type(page_index) is not int or not 0 <= page_index < packet.total_pages:
            raise ValidationError("Context delivery history refers to an unknown packet page.")
        expected_digest, expected_refs = packet.page_commitments[page_index]
        actual_refs = tuple(RecordRef.from_value(value) for value in payload.get("record_refs", ()))
        if payload.get("page_sha256") != expected_digest or actual_refs != expected_refs:
            raise ValidationError("Context delivery history does not match the exact committed page.")
        prior = delivered.get(page_index)
        if prior is not None and prior != (expected_digest, expected_refs):
            raise ValidationError("Context page has conflicting supplied history.")
        delivered[page_index] = (expected_digest, expected_refs)
    return tuple(sorted(delivered))


def _validate_page_commitment(packet, page):
    if not isinstance(page, ContextPageV1) or not 0 <= page.index < packet.total_pages:
        raise ValidationError("Context delivery must identify one committed continuation page.")
    expected_digest, expected_refs = packet.page_commitments[page.index]
    if (page.content.get("packet_sha256") != packet.packet_sha256
            or page.content_sha256 != expected_digest
            or sha256_bytes(canonical_json(page.content)) != expected_digest
            or _page_refs(page) != expected_refs):
        raise ValidationError("Context page content does not match its exact packet commitment.")


def _mandatory_closure(snapshot, task, by_id):
    pending = [task.id]
    for field in ("criterion_ids", "requirement_ids", "depends_on", "context_refs", "required_context"):
        pending.extend(_referenced_ids(task.body.get(field, ())))
    for criterion_id, owner in snapshot.manifest.owners.items():
        if owner == task.id:
            pending.append(criterion_id)
    included = set()
    while pending:
        record_id = pending.pop()
        if record_id in included:
            continue
        record = by_id.get(record_id)
        if record is None:
            raise ValidationError("Task context encountered a dangling mandatory record reference.")
        included.add(record_id)
        fields = {
            "task": ("criterion_ids", "requirement_ids", "depends_on", "context_refs", "required_context"),
            "requirement": ("criterion_ids", "source_refs"),
            "acceptance_criterion": ("requirement_ids", "scenario_ids", "source_refs"),
            "scenario": ("criterion_ids",),
            "user_journey": ("requirement_ids", "scenario_ids", "source_refs"),
        }.get(record.kind, ("context_refs", "required_context"))
        for field in fields:
            pending.extend(_referenced_ids(record.body.get(field, ())))
    # Include journeys and scenarios linked by the exact mandatory requirements/criteria.
    req_ids = {item.id for item in (by_id[key] for key in included) if item.kind == "requirement"}
    criterion_ids = {item.id for item in (by_id[key] for key in included) if item.kind == "acceptance_criterion"}
    for record in snapshot.records:
        if record.kind == "user_journey" and req_ids.intersection(_referenced_ids(record.body.get("requirement_ids", ()))):
            included.add(record.id)
            for source_id in _referenced_ids(record.body.get("source_refs", ())):
                if source_id in by_id:
                    included.add(source_id)
        if record.kind == "scenario" and criterion_ids.intersection(_referenced_ids(record.body.get("criterion_ids", ()))):
            included.add(record.id)
    return tuple(sorted(included))


def _sections(snapshot, task, required_ids, supporting, by_id):
    sections = []
    for part_name, title in zip(_PART_NAMES, _PART_TITLES):
        records = [by_id[item] for item in required_ids if by_id[item].kind in _KINDS_BY_PART[part_name]]
        if part_name == "part_5":
            records += [record for record in (by_id[item] for item in required_ids)
                        if record.kind == "task" and record.body.get("depends_on")]
        if part_name == "part_6":
            records = [task]
        if part_name == "part_8":
            records = list(supporting)
        sections.append({
            "name": part_name, "title": title,
            "records": [_record_payload(record) for record in sorted(records, key=lambda item: item.id)],
        })
    return sections


def _record_payload(record):
    return {
        "reference": record.reference().to_mapping(), "body": json_value(record.body),
        "authority": json_value(record.body.get("authority")),
        "source_refs": list(_referenced_ids(record.body.get("source_refs", ()))),
    }


def _rank_supporting_records(task, query, candidates, limit):
    tokens = set(_tokens(query))
    scored = []
    for record in candidates:
        text = record.id + " " + record.kind + " " + canonical_json(json_value(record.body)).decode("utf-8")
        score = len(tokens & set(_tokens(text)))
        if score:
            scored.append((score, record))
    scored.sort(key=lambda item: (-item[0], item[1].id, item[1].revision, item[1].content_sha256))
    return [record for _, record in scored[:limit]]


def _paginate(body, packet_sha, policy):
    sections = body["sections"]
    pages_payload = []
    page = {"schema": body["schema"], "packet_sha256": packet_sha, "page_index": 0, "sections": []}
    for section in sections:
        for record in section["records"]:
            entry = {"name": section["name"], "title": section["title"], "records": [record]}
            candidate = dict(page)
            candidate["sections"] = [*page["sections"], entry]
            if len(canonical_json(candidate)) > policy.page_bytes and page["sections"]:
                pages_payload.append(page)
                page = {"schema": body["schema"], "packet_sha256": packet_sha,
                        "page_index": len(pages_payload), "sections": [entry]}
                if len(canonical_json(page)) > policy.page_bytes:
                    raise ValidationError("A mandatory context record exceeds the admitted page byte limit.")
            elif len(canonical_json(candidate)) > policy.page_bytes:
                # One record cannot be split without violating exact record delivery.
                raise ValidationError("A mandatory context record exceeds the admitted page byte limit.")
            else:
                page = candidate
    if page["sections"] or not pages_payload:
        pages_payload.append(page)
    result = []
    for index, payload in enumerate(pages_payload[:policy.max_pages]):
        encoded = canonical_json(payload)
        continuation = None if index + 1 >= len(pages_payload) else sha256_bytes(
            canonical_json({"packet_sha256": packet_sha, "next_page": index + 1}),
        )
        result.append(ContextPageV1(
            index, freeze_json(payload), sha256_bytes(encoded), continuation, len(encoded),
        ))
    return tuple(result)


def _page_refs(page):
    return tuple(RecordRef.from_value(record["reference"])
                 for section in page.content["sections"] for record in section["records"])


def _task_query(task):
    fields = ("scope", "tdd_contract", "criterion_ids", "requirement_ids")
    return " ".join(str(task.body[field]) for field in fields if field in task.body)


def _referenced_ids(value):
    if isinstance(value, str) and value.strip():
        return (value,)
    if isinstance(value, Mapping):
        record_id = value.get("id")
        return (record_id,) if _text(record_id) else ()
    if isinstance(value, (tuple, list)):
        return tuple(item for part in value for item in _referenced_ids(part))
    return ()


def _tokens(value):
    return tuple(token for token in re.findall(r"[\w-]+", str(value).casefold()) if len(token) > 1)


def _excerpt(value, limit=240):
    return value[:limit]


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _text_or_unknown(value):
    return value.strip() if _text(value) else "unknown"


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)
