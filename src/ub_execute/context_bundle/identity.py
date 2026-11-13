"""JCS serialization and domain-separated identities for context records."""

from dataclasses import dataclass, field
import hashlib
import json
import math
import re
import struct
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from .errors import ValidationError


IDENTITY_VERSION = 2
SERIALIZATION_PROFILE = "spec-relay-jcs-v1"
MAX_JSON_BYTES = 1_048_576
MAX_JSON_DEPTH = 64
MAX_SAFE_INTEGER = 9_007_199_254_740_991
_ENVELOPE_ONLY_FIELDS = frozenset({
    "envelope", "freeze_approval", "frozen_bundle_sha256", "report_set",
    "report_set_sha256", "review_content_sha256", "review_reports",
})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class BundleIdentity:
    """The review-content SHA and the freeze-envelope SHA."""

    review_content_sha256: str
    frozen_bundle_sha256: str


@dataclass(frozen=True)
class RecordRef:
    """A pinned reference to one exact immutable record revision."""

    id: str
    revision: int
    kind: str
    schema_version: int
    content_sha256: str

    def __post_init__(self):
        _validate_ref_fields(self.id, self.revision, self.kind, self.schema_version, self.content_sha256)


@dataclass(frozen=True)
class CanonicalRecord:
    """An immutable record body whose digest binds all identity fields."""

    id: str
    revision: int
    kind: str
    schema_version: int
    body: Mapping[str, Any]
    content_sha256: str = field(init=False)

    def __post_init__(self):
        _validate_record_fields(self.id, self.revision, self.kind, self.schema_version)
        body = freeze_json(self.body)
        if not isinstance(body, Mapping):
            raise ValidationError("A canonical record body must be an object.")
        if {"id", "revision", "kind", "schema_version", "content_digest"}.intersection(body):
            raise ValidationError("Canonical record identity fields belong in the outer record envelope.")
        object.__setattr__(self, "body", body)
        object.__setattr__(self, "content_sha256", canonical_record_sha256(self))

    def reference(self) -> RecordRef:
        return RecordRef(self.id, self.revision, self.kind, self.schema_version, self.content_sha256)


@dataclass(frozen=True)
class GraphEdge:
    """A pinned, typed relationship between exact record revisions."""

    relation_schema_id: str
    source: RecordRef
    target: RecordRef
    properties: Mapping[str, Any]
    edge_sha256: str = field(init=False)

    def __post_init__(self):
        if not isinstance(self.relation_schema_id, str) or not self.relation_schema_id.strip():
            raise ValidationError("A graph edge needs a relation schema ID.")
        if not isinstance(self.source, RecordRef) or not isinstance(self.target, RecordRef):
            raise ValidationError("Graph edges need exact source and target references.")
        properties = freeze_json(self.properties)
        if not isinstance(properties, Mapping):
            raise ValidationError("Graph edge properties must be an object.")
        object.__setattr__(self, "properties", properties)
        object.__setattr__(self, "edge_sha256", edge_sha256(self))


def canonical_json(value: Any) -> bytes:
    """Serialize the accepted JSON subset with RFC 8785 JCS."""
    _validate_json(value, set(), 0, [0])
    try:
        import rfc8785

        encoded = rfc8785.dumps(_plain_json(value))
    except Exception as exc:
        raise ValidationError("The value cannot be serialized with the JCS profile.") from exc
    if len(encoded) > MAX_JSON_BYTES:
        raise ValidationError("Canonical JSON exceeds the maximum byte size.")
    return encoded


def parse_json_strict(data: bytes | str) -> Any:
    """Parse JSON while rejecting duplicate keys and non-I-JSON values."""
    if isinstance(data, bytes):
        if len(data) > MAX_JSON_BYTES:
            raise ValidationError("JSON input exceeds the maximum byte size.")
        try:
            text = data.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            raise ValidationError("JSON input must use valid UTF-8.") from exc
    elif isinstance(data, str):
        try:
            encoded = data.encode("utf-8", "strict")
        except UnicodeEncodeError as exc:
            raise ValidationError("JSON input contains malformed Unicode.") from exc
        if len(encoded) > MAX_JSON_BYTES:
            raise ValidationError("JSON input exceeds the maximum byte size.")
        text = data
    else:
        raise ValidationError("JSON input must be UTF-8 bytes or text.")
    try:
        value = json.loads(text, object_pairs_hook=_object_without_duplicate_keys, parse_constant=_reject_constant)
        _validate_json(value, set(), 0, [0])
        return value
    except ValidationError:
        raise
    except (json.JSONDecodeError, UnicodeError, TypeError, ValueError) as exc:
        raise ValidationError("JSON input is malformed or outside the accepted JSON subset.") from exc


def freeze_json(value: Any) -> Any:
    """Copy and recursively freeze one accepted JSON tree."""
    _validate_json(value, set(), 0, [0])
    return _freeze(value)


def sha256_bytes(value: bytes) -> str:
    if not isinstance(value, bytes):
        raise TypeError("SHA-256 input must be bytes.")
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value))


def review_content_sha256(payload: Mapping[str, Any]) -> str:
    """Hash a review payload that contains no envelope-only attachment fields."""
    if not isinstance(payload, Mapping):
        raise ValidationError("Review content must be an object.")
    attached = _ENVELOPE_ONLY_FIELDS.intersection(payload)
    if attached:
        raise ValidationError("Review content cannot contain report, approval, or freeze-envelope attachments.")
    return _domain_sha256("spec-relay/review/v2", {
        "identity_version": IDENTITY_VERSION,
        "serialization_profile": SERIALIZATION_PROFILE,
        "review_content": payload,
    })


def frozen_bundle_sha256(
    review_content_sha: str,
    report_set_sha: str,
    approval_sha: str,
    policy_sha: str,
    *,
    metadata: Mapping[str, Any] | None = None,
) -> str:
    """Build the second-stage identity without including its future digest."""
    values = (review_content_sha, report_set_sha, approval_sha, policy_sha)
    _require_full_digests(values)
    if metadata is not None and not isinstance(metadata, Mapping):
        raise ValidationError("Bundle metadata must be an object.")
    envelope = {
        "identity_version": IDENTITY_VERSION,
        "serialization_profile": SERIALIZATION_PROFILE,
        "review_content_sha256": review_content_sha,
        "report_set_sha256": report_set_sha,
        "approval_sha256": approval_sha,
        "policy_sha256": policy_sha,
        "metadata": {} if metadata is None else dict(metadata),
    }
    return _domain_sha256("spec-relay/frozen-bundle/v2", envelope)


def bundle_identity(
    payload: Mapping[str, Any], report_set_sha: str, approval_sha: str,
    policy_sha: str, *, metadata: Mapping[str, Any] | None = None,
) -> BundleIdentity:
    review_sha = review_content_sha256(payload)
    return BundleIdentity(
        review_sha,
        frozen_bundle_sha256(review_sha, report_set_sha, approval_sha, policy_sha, metadata=metadata),
    )


def canonical_record_sha256(record: CanonicalRecord | Mapping[str, Any]) -> str:
    """Hash ID, revision, kind, schema version, and full body under a fixed domain."""
    if isinstance(record, CanonicalRecord):
        values = (record.id, record.revision, record.kind, record.schema_version, record.body)
    elif isinstance(record, Mapping):
        if set(record) != {"id", "revision", "kind", "schema_version", "body"}:
            raise ValidationError("Canonical record identity fields must use the closed schema.")
        values = tuple(record[key] for key in ("id", "revision", "kind", "schema_version", "body"))
    else:
        raise ValidationError("Canonical record input must be a record or object.")
    record_id, revision, kind, schema_version, body = values
    _validate_record_fields(record_id, revision, kind, schema_version)
    if not isinstance(body, Mapping):
        raise ValidationError("A canonical record body must be an object.")
    if {"id", "revision", "kind", "schema_version", "content_digest"}.intersection(body):
        raise ValidationError("Canonical record identity fields belong in the outer record envelope.")
    envelope = {
        "identity_version": "spec-relay-record-v1",
        "serialization_profile": SERIALIZATION_PROFILE,
        "id": record_id,
        "revision": revision,
        "kind": kind,
        "schema_version": schema_version,
        "body": body,
    }
    return _domain_sha256("spec-relay/record/v1", envelope)


def edge_sha256(edge: GraphEdge | Mapping[str, Any]) -> str:
    """Hash all exact edge endpoints and typed edge properties."""
    if isinstance(edge, GraphEdge):
        relation, source, target, properties = edge.relation_schema_id, edge.source, edge.target, edge.properties
    elif isinstance(edge, Mapping):
        if set(edge) != {"relation_schema_id", "source", "target", "properties"}:
            raise ValidationError("Graph edge mappings must use the closed edge schema.")
        relation, source, target, properties = (edge.get(key) for key in ("relation_schema_id", "source", "target", "properties"))
    else:
        raise ValidationError("Graph edge input must be a typed edge or object.")
    source_ref = _ref_mapping(source)
    target_ref = _ref_mapping(target)
    if not isinstance(relation, str) or not relation.strip() or not isinstance(properties, Mapping):
        raise ValidationError("Graph edge fields do not match the closed schema.")
    envelope = {
        "identity_version": "spec-relay-edge-v1",
        "serialization_profile": SERIALIZATION_PROFILE,
        "relation_schema_id": relation,
        "source": source_ref,
        "target": target_ref,
        "properties": properties,
    }
    return _domain_sha256("spec-relay/edge/v1", envelope)


def graph_binding_sha256(records: Sequence[CanonicalRecord], edges: Sequence[GraphEdge]) -> str:
    """Hash unique, sorted record refs and edge identities."""
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise ValidationError("Graph records must be a sequence.")
    if not isinstance(edges, Sequence) or isinstance(edges, (str, bytes)):
        raise ValidationError("Graph edges must be a sequence.")
    refs = [record.reference() if isinstance(record, CanonicalRecord) else None for record in records]
    if any(ref is None for ref in refs):
        raise ValidationError("Graph records must be canonical records.")
    record_keys = [_ref_sort_key(ref) for ref in refs]
    if len(set(record_keys)) != len(record_keys):
        raise ValidationError("Graph record identities must be unique.")
    if any(not isinstance(edge, GraphEdge) for edge in edges):
        raise ValidationError("Graph edges must use the typed edge contract.")
    edge_keys = [_edge_sort_key(edge) for edge in edges]
    if len(set(edge_keys)) != len(edge_keys):
        raise ValidationError("Graph edge sort keys must be unique.")
    body = {
        "identity_version": "spec-relay-graph-v1",
        "serialization_profile": SERIALIZATION_PROFILE,
        "records": [ref.__dict__ for _, ref in sorted(zip(record_keys, refs), key=lambda item: item[0])],
        "edges": [edge.edge_sha256 for _, edge in sorted(zip(edge_keys, edges), key=lambda item: item[0])],
    }
    return _domain_sha256("spec-relay/graph/v1", body)


def classification_target_sha256_for(
    record_ref: RecordRef | Mapping[str, Any], source_record_refs: Sequence[RecordRef | Mapping[str, Any]],
    graph_digest: str, policy_digest: str, prior_manifest_digest: str | None,
) -> str:
    """Build a non-circular preimage for a preparatory classification review."""
    target = _ref_mapping(record_ref)
    if not isinstance(source_record_refs, Sequence) or isinstance(source_record_refs, (str, bytes)):
        raise ValidationError("Classification source references must be a sequence.")
    sources = [_ref_mapping(reference) for reference in source_record_refs]
    source_keys = [tuple(_ref_sort_key(RecordRef(**reference))) for reference in sources]
    if len(source_keys) != len(set(source_keys)):
        raise ValidationError("Classification source references must be unique.")
    if not _is_full_sha256(graph_digest) or not _is_full_sha256(policy_digest):
        raise ValidationError("Classification targets need graph and policy SHA-256 identities.")
    if prior_manifest_digest is not None and not _is_full_sha256(prior_manifest_digest):
        raise ValidationError("A prior classification manifest must be a full SHA-256 digest or null.")
    envelope = {
        "identity_version": "spec-relay-classification-target-v1",
        "serialization_profile": SERIALIZATION_PROFILE,
        "record_ref": target,
        "source_record_refs": [reference for _, reference in sorted(zip(source_keys, sources), key=lambda pair: pair[0])],
        "graph_binding_sha256": graph_digest,
        "policy_sha256": policy_digest,
        "prior_manifest_sha256": prior_manifest_digest,
    }
    return _domain_sha256("spec-relay/classification-target/v1", envelope)


def _object_without_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("JSON input contains a duplicate object key.")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValidationError(f"JSON input contains unsupported numeric constant {value}.")


def _validate_json(value, seen, depth, budget):
    if depth > MAX_JSON_DEPTH:
        raise ValidationError("JSON input exceeds the maximum nesting depth.")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        try:
            size = len(value.encode("utf-8", "strict"))
        except UnicodeEncodeError as exc:
            raise ValidationError("JSON strings must contain Unicode scalar values.") from exc
        _add_size(budget, size + 2)
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValidationError("JSON integers must fit the interoperable safe-integer range.")
        _add_size(budget, 16)
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValidationError("JSON numbers must be finite.")
        _add_size(budget, 32)
        return
    if isinstance(value, Mapping):
        _add_size(budget, 2)
        _guard_cycle(value, seen)
        try:
            for key, child in value.items():
                if not isinstance(key, str):
                    raise ValidationError("JSON object keys must be strings.")
                _validate_json(key, seen, depth + 1, budget)
                _add_size(budget, 2)
                _validate_json(child, seen, depth + 1, budget)
        finally:
            seen.remove(id(value))
        return
    if isinstance(value, (list, tuple)):
        _add_size(budget, 2)
        _guard_cycle(value, seen)
        try:
            for child in value:
                _validate_json(child, seen, depth + 1, budget)
        finally:
            seen.remove(id(value))
        return
    raise ValidationError("Values must be JSON-compatible and use the accepted data model.")


def _add_size(budget, size):
    budget[0] += size
    if budget[0] > MAX_JSON_BYTES:
        raise ValidationError("JSON input exceeds the maximum byte size.")


def _guard_cycle(value, seen):
    identity = id(value)
    if identity in seen:
        raise ValidationError("JSON values cannot contain reference cycles.")
    seen.add(identity)


def _freeze(value):
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(child) for key, child in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(child) for child in value)
    return value


def _plain_json(value):
    if isinstance(value, Mapping):
        return {key: _plain_json(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain_json(child) for child in value]
    return value


def _domain_sha256(domain: str, envelope: Mapping[str, Any]) -> str:
    preimage = domain.encode("ascii") + b"\0" + canonical_json(envelope)
    return sha256_bytes(preimage)


def _validate_record_fields(record_id, revision, kind, schema_version):
    if not isinstance(record_id, str) or not record_id.strip():
        raise ValidationError("Canonical record ID must be non-empty text.")
    if type(revision) is not int or revision < 1:
        raise ValidationError("Canonical record revision must be a positive integer.")
    if not isinstance(kind, str) or not kind.strip():
        raise ValidationError("Canonical record kind must be non-empty text.")
    if type(schema_version) is not int or schema_version < 1:
        raise ValidationError("Canonical record schema version must be a positive integer.")


def _validate_ref_fields(record_id, revision, kind, schema_version, digest):
    _validate_record_fields(record_id, revision, kind, schema_version)
    if not isinstance(digest, str) or _SHA256_RE.fullmatch(digest) is None:
        raise ValidationError("Record references need a full lowercase content SHA-256.")


def _ref_mapping(value):
    if isinstance(value, RecordRef):
        return {
            "id": value.id, "revision": value.revision, "kind": value.kind,
            "schema_version": value.schema_version, "content_sha256": value.content_sha256,
        }
    if isinstance(value, Mapping):
        fields = ("id", "revision", "kind", "schema_version", "content_sha256")
        if set(value) != set(fields):
            raise ValidationError("Pinned references must bind ID, revision, kind, schema, and content SHA.")
        _validate_ref_fields(*(value[key] for key in fields))
        return dict(value)
    raise ValidationError("Graph edge endpoints must be exact record references.")


def _is_full_sha256(value):
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _ref_sort_key(ref):
    parts = (ref.id.encode("utf-8"), str(ref.revision).encode("ascii"), ref.kind.encode("utf-8"), str(ref.schema_version).encode("ascii"))
    return b"".join(struct.pack(">I", len(part)) + part for part in parts)


def _edge_sort_key(edge):
    parts = (
        _ref_sort_key(edge.source), edge.relation_schema_id.encode("utf-8"),
        _ref_sort_key(edge.target), canonical_json(edge.properties),
    )
    return b"".join(struct.pack(">I", len(part)) + part for part in parts)


def _require_full_digests(values):
    if any(not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None for value in values):
        raise ValidationError("Every frozen bundle input must be a full lowercase SHA-256 digest.")
