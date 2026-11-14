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


IDENTITY_VERSION = 3
SERIALIZATION_PROFILE = "spec-relay-jcs-v1"
PRODUCT_VALUE_DOMAIN = "spec-relay-safe-number-v3"
MAX_JSON_BYTES = 1_048_576
MAX_CAPTURE_JSON_BYTES = 10 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_SAFE_INTEGER = 9_007_199_254_740_991
# JCS output is at most 32 times this lower bound: finite numbers need at most
# 32 bytes, escaped strings at most six bytes per scalar, and punctuation is
# counted exactly. This keeps serialization bounded before its exact check.
_ENVELOPE_ONLY_FIELDS = frozenset({
    "envelope", "freeze_approval", "frozen_bundle_sha256", "report_set",
    "report_set_sha256", "review_content_sha256", "review_reports",
})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTEXT_IDENTITY_PURPOSES = frozenset({
    "record", "edge", "graph", "review_content", "frozen_bundle",
    "classification_target", "draft_record", "obligation_manifest",
    "classification_proof", "authority_index", "check_definition",
    "check_catalog", "authority_operation", "authority_transition_request",
    "authority_grant", "authority_target", "event", "event_request",
    "capture_request", "capture_observation", "actor_provenance",
    "target_snapshot",
    "planning_freeze_request", "freeze_dependencies",
    "direct_applicability_manifest", "content_schema",
    "record_set", "direct_applicability_v2", "profile_link_validation",
    "profile_foundation", "parent_applicability_rule", "parent_applicability",
    "obligation_derivation_policy", "resolved_obligation_manifest_v2",
})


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

    @classmethod
    def from_value(cls, value: "RecordRef | Mapping[str, Any]") -> "RecordRef":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping) or set(value) != {"id", "revision", "kind", "schema_version", "content_sha256"}:
            raise ValidationError("Pinned references must bind ID, revision, kind, schema, and content SHA.")
        return cls(**dict(value))

    def to_mapping(self) -> dict[str, Any]:
        return {
            "id": self.id, "revision": self.revision, "kind": self.kind,
            "schema_version": self.schema_version, "content_sha256": self.content_sha256,
        }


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


@dataclass(frozen=True)
class RawSourceIdentity:
    """Bind one source record revision to its raw artifact bytes."""

    source_ref: RecordRef
    raw_sha256: str
    media_type: str
    byte_length: int

    def __post_init__(self):
        _validate_raw_source_reference(self.source_ref)
        _validate_raw_source_sha(self.raw_sha256)
        _validate_raw_source_media(self.media_type)
        _validate_raw_source_length(self.byte_length)


@dataclass(frozen=True)
class ClassificationContext:
    """Exact non-circular inputs for one preparatory classification review."""

    raw_source_artifacts: tuple[RawSourceIdentity, ...]
    target_snapshot_sha256: str
    check_catalog_sha256: str
    proposed_changes: Mapping[str, Any]
    preparatory_parent_revision: int
    preparatory_state_head_sha256: str | None

    def __post_init__(self):
        _validate_classification_source_artifacts(self.raw_source_artifacts)
        _validate_classification_target_snapshot(self.target_snapshot_sha256)
        _validate_classification_catalog(self.check_catalog_sha256)
        _validate_classification_parent_revision(self.preparatory_parent_revision)
        _validate_classification_parent_head(self.preparatory_state_head_sha256)
        changes = freeze_json(self.proposed_changes)
        if not isinstance(changes, Mapping):
            raise ValidationError("Classification proposed changes must be an immutable object.")
        object.__setattr__(self, "raw_source_artifacts", tuple(self.raw_source_artifacts))
        object.__setattr__(self, "proposed_changes", changes)

    def to_mapping(self):
        return {
            "raw_source_artifacts": [
                {"source_ref": item.source_ref.to_mapping(), "raw_sha256": item.raw_sha256,
                 "media_type": item.media_type, "byte_length": item.byte_length}
                for item in self.raw_source_artifacts
            ],
            "target_snapshot_sha256": self.target_snapshot_sha256,
            "check_catalog_sha256": self.check_catalog_sha256,
            "proposed_changes": json_value(self.proposed_changes),
            "preparatory_parent_revision": self.preparatory_parent_revision,
            "preparatory_state_head_sha256": self.preparatory_state_head_sha256,
        }


def _validate_raw_source_reference(reference):
    if not isinstance(reference, RecordRef):
        raise ValidationError("Raw source identities need a pinned record and complete immutable artifact reference.")


def _validate_raw_source_sha(digest):
    if not _is_full_sha256(digest):
        raise ValidationError("Raw source identities need a pinned record and complete immutable artifact reference.")


def _validate_raw_source_media(media_type):
    if not isinstance(media_type, str) or not media_type.strip():
        raise ValidationError("Raw source identities need a pinned record and complete immutable artifact reference.")


def _validate_raw_source_length(byte_length):
    if type(byte_length) is not int or byte_length < 0:
        raise ValidationError("Raw source identities need a pinned record and complete immutable artifact reference.")


def _validate_classification_source_artifacts(sources):
    if not isinstance(sources, tuple) or not all(isinstance(item, RawSourceIdentity) for item in sources):
        raise ValidationError("Classification context needs typed raw source artifact identities.")


def _validate_classification_target_snapshot(digest):
    if not _is_full_sha256(digest):
        raise ValidationError("Classification context needs exact target and catalog SHAs.")


def _validate_classification_catalog(digest):
    if not _is_full_sha256(digest):
        raise ValidationError("Classification context needs exact target and catalog SHAs.")


def _validate_classification_parent_revision(revision):
    if type(revision) is not int or revision < 0:
        raise ValidationError("Classification context needs a non-negative preparatory parent revision.")


def _validate_classification_parent_head(digest):
    if digest is not None and not _is_full_sha256(digest):
        raise ValidationError("Classification context head must be null or a full SHA-256 digest.")


def canonical_json(value: Any) -> bytes:
    """Serialize the accepted JSON subset with RFC 8785 JCS."""
    return _canonical_json_with_limit(value, MAX_JSON_BYTES)


def _canonical_json_with_limit(value, max_bytes):
    _validate_json(value, set(), 0, [0], max_bytes)
    try:
        import rfc8785

        encoded = rfc8785.dumps(_plain_json(value))
    except Exception as exc:
        raise ValidationError("The value cannot be serialized with the JCS profile.") from exc
    if len(encoded) > max_bytes:
        raise ValidationError("Canonical JSON exceeds the maximum byte size.")
    return encoded


def parse_json_strict(data: bytes | str) -> Any:
    """Parse JSON while rejecting duplicate keys and non-I-JSON values."""
    return _parse_json_strict_with_limit(data, MAX_JSON_BYTES)


def _parse_json_strict_with_limit(data, max_bytes):
    text = _decode_json_text(data, max_bytes)
    try:
        value = json.loads(text, object_pairs_hook=_object_without_duplicate_keys, parse_constant=_reject_constant)
        _validate_json(value, set(), 0, None, None)
        return value
    except ValidationError:
        raise
    except (json.JSONDecodeError, UnicodeError, TypeError, ValueError) as exc:
        raise ValidationError("JSON input is malformed or outside the accepted JSON subset.") from exc


def _decode_json_text(data, max_bytes=MAX_JSON_BYTES):
    if isinstance(data, bytes):
        if len(data) > max_bytes:
            raise ValidationError("JSON input exceeds the maximum byte size.")
        try:
            return data.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            raise ValidationError("JSON input must use valid UTF-8.") from exc
    if isinstance(data, str):
        try:
            encoded = data.encode("utf-8", "strict")
        except UnicodeEncodeError as exc:
            raise ValidationError("JSON input contains malformed Unicode.") from exc
        if len(encoded) > max_bytes:
            raise ValidationError("JSON input exceeds the maximum byte size.")
        return data
    raise ValidationError("JSON input must be UTF-8 bytes or text.")


def freeze_json(value: Any) -> Any:
    """Copy and recursively freeze one accepted JSON tree."""
    _canonical_json_with_limit(value, MAX_JSON_BYTES)
    return _freeze(value)


def sha256_bytes(value: bytes) -> str:
    if not isinstance(value, bytes):
        raise TypeError("SHA-256 input must be bytes.")
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value))


def context_identity_sha256(purpose: str, payload: Any) -> str:
    """Hash one closed semantic identity under the current context profile."""
    if not isinstance(purpose, str) or purpose not in _CONTEXT_IDENTITY_PURPOSES:
        raise ValidationError("Context identity purpose is not supported.")
    envelope = {
        "identity_version": IDENTITY_VERSION,
        "serialization_profile": SERIALIZATION_PROFILE,
        "product_value_domain": PRODUCT_VALUE_DOMAIN,
        "purpose": purpose,
        "payload": payload,
    }
    tag = f"spec-relay/context-identity/{purpose}/v{IDENTITY_VERSION}".encode("ascii")
    return sha256_bytes(tag + b"\0" + canonical_json(envelope))


def verify_context_identity_envelope(value: Mapping[str, Any], purpose: str) -> str:
    """Return the current expected digest; reject historical or split profiles."""
    fields = {"identity_version", "serialization_profile", "product_value_domain", "purpose", "payload"}
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValidationError("Context identity envelopes must use the closed versioned schema.")
    if (value["identity_version"] != IDENTITY_VERSION
            or value["serialization_profile"] != SERIALIZATION_PROFILE
            or value["product_value_domain"] != PRODUCT_VALUE_DOMAIN
            or value["purpose"] != purpose):
        raise ValidationError("The context identity profile is not current.")
    return context_identity_sha256(purpose, value["payload"])


def target_snapshot_sha256(target: Mapping[str, Any]) -> str:
    if not isinstance(target, Mapping):
        raise ValidationError("Target snapshots must be immutable JSON objects.")
    return context_identity_sha256("target_snapshot", {"target": target})


def review_content_sha256(payload: Mapping[str, Any]) -> str:
    """Hash a review payload that contains no envelope-only attachment fields."""
    if not isinstance(payload, Mapping):
        raise ValidationError("Review content must be an object.")
    attached = _ENVELOPE_ONLY_FIELDS.intersection(payload)
    if attached:
        raise ValidationError("Review content cannot contain report, approval, or freeze-envelope attachments.")
    return context_identity_sha256("review_content", {"review_content": payload})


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
        "review_content_sha256": review_content_sha,
        "report_set_sha256": report_set_sha,
        "approval_sha256": approval_sha,
        "policy_sha256": policy_sha,
        "metadata": {} if metadata is None else dict(metadata),
    }
    return context_identity_sha256("frozen_bundle", envelope)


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
        "id": record_id,
        "revision": revision,
        "kind": kind,
        "schema_version": schema_version,
        "body": body,
    }
    return context_identity_sha256("record", envelope)


def edge_sha256(edge: GraphEdge | Mapping[str, Any]) -> str:
    """Hash all exact edge endpoints and typed edge properties."""
    if not isinstance(edge, GraphEdge):
        raise ValidationError("Graph edge identity requires an immutable typed edge.")
    return context_identity_sha256("edge", _edge_envelope(edge))


def _edge_envelope(edge):
    return {
        "identity_version": "spec-relay-edge-v3",
        "serialization_profile": SERIALIZATION_PROFILE,
        "relation_schema_id": edge.relation_schema_id,
        "source": edge.source.to_mapping(),
        "target": edge.target.to_mapping(),
        "properties": edge.properties,
    }


def graph_binding_sha256(records: Sequence[CanonicalRecord], edges: Sequence[GraphEdge]) -> str:
    """Hash unique, sorted record refs and edge identities."""
    records_sorted = _sorted_graph_records(records)
    edges_sorted = _sorted_graph_edges(edges)
    body = {
        "identity_version": "spec-relay-graph-v3",
        "serialization_profile": SERIALIZATION_PROFILE,
        "records": [ref.to_mapping() for ref in records_sorted],
        "edges": [edge.edge_sha256 for edge in edges_sorted],
    }
    return context_identity_sha256("graph", body)


def _sorted_graph_records(records):
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise ValidationError("Graph records must be a sequence.")
    refs = tuple(record.reference() for record in records if isinstance(record, CanonicalRecord))
    if len(refs) != len(records):
        raise ValidationError("Graph records must be canonical records.")
    keys = tuple(_ref_sort_key(ref) for ref in refs)
    if len(set(keys)) != len(keys):
        raise ValidationError("Graph record identities must be unique.")
    return tuple(ref for _, ref in sorted(zip(keys, refs), key=lambda pair: pair[0]))


def _sorted_graph_edges(edges):
    if not isinstance(edges, Sequence) or isinstance(edges, (str, bytes)):
        raise ValidationError("Graph edges must be a sequence.")
    if not all(isinstance(edge, GraphEdge) for edge in edges):
        raise ValidationError("Graph edges must use the typed edge contract.")
    keyed = tuple((_edge_sort_key(edge), edge) for edge in edges)
    keys = tuple(key for key, _ in keyed)
    if len(set(keys)) != len(keys):
        raise ValidationError("Graph edge sort keys must be unique.")
    return tuple(edge for _, edge in sorted(keyed, key=lambda pair: pair[0]))


def classification_target_sha256_for(
    record_ref: RecordRef, source_record_refs: Sequence[RecordRef],
    graph_digest: str, policy_digest: str, prior_manifest_digest: str | None,
    context: ClassificationContext | None = None,
) -> str:
    """Build a non-circular preimage for a preparatory classification review."""
    if not isinstance(record_ref, RecordRef):
        raise ValidationError("Classification targets need an immutable pinned record reference.")
    if not isinstance(context, ClassificationContext):
        raise ValidationError("Classification targets need complete typed preparatory context.")
    target = record_ref.to_mapping()
    sources = _sorted_source_references(source_record_refs)
    raw_sources = tuple(sorted(context.raw_source_artifacts, key=lambda item: _ref_sort_key(item.source_ref)))
    expected_raw_refs = sources
    if record_ref.kind == "source":
        expected_raw_refs = tuple(sorted((*sources, record_ref), key=_ref_sort_key))
    if tuple(item.source_ref for item in raw_sources) != expected_raw_refs:
        raise ValidationError("Classification raw source identities must match every exact source reference.")
    if not _is_full_sha256(graph_digest) or not _is_full_sha256(policy_digest):
        raise ValidationError("Classification targets need graph and policy SHA-256 identities.")
    if prior_manifest_digest is not None and not _is_full_sha256(prior_manifest_digest):
        raise ValidationError("A prior classification manifest must be a full SHA-256 digest or null.")
    envelope = {
        "record_ref": target,
        "source_record_refs": [reference.to_mapping() for reference in sources],
        "graph_binding_sha256": graph_digest,
        "policy_sha256": policy_digest,
        "prior_manifest_sha256": prior_manifest_digest,
        "context": context.to_mapping(),
    }
    return context_identity_sha256("classification_target", envelope)


def _sorted_source_references(values):
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes)) or not all(isinstance(item, RecordRef) for item in values):
        raise ValidationError("Classification source references must be pinned records.")
    keyed = tuple((_ref_sort_key(item), item) for item in values)
    keys = tuple(key for key, _ in keyed)
    if len(set(keys)) != len(keys):
        raise ValidationError("Classification source references must be unique.")
    return tuple(item for _, item in sorted(keyed, key=lambda pair: pair[0]))


def _object_without_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("JSON input contains a duplicate object key.")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValidationError(f"JSON input contains unsupported numeric constant {value}.")


def _validate_json(value, seen, depth, budget, max_bytes=MAX_JSON_BYTES):
    if depth > MAX_JSON_DEPTH:
        raise ValidationError("JSON input exceeds the maximum nesting depth.")
    scalar_size = _validate_json_scalar(value, max_bytes)
    if scalar_size is not None:
        _add_size(budget, scalar_size, max_bytes)
        return
    if isinstance(value, Mapping):
        _validate_json_object(value, seen, depth, budget, max_bytes)
        return
    if isinstance(value, (list, tuple)):
        _validate_json_array(value, seen, depth, budget, max_bytes)
        return
    raise ValidationError("Values must be JSON-compatible and use the accepted data model.")


def _validate_json_scalar(value, max_bytes):
    if value is None:
        return 4
    if isinstance(value, bool):
        return 4 if value else 5
    if isinstance(value, str):
        return _json_string_size(value, max_bytes)
    if isinstance(value, (int, float)):
        return _json_number_size(value)
    return None


def _json_string_size(value, max_bytes):
    if max_bytes is not None and len(value) + 2 > max_bytes:
        raise ValidationError("Canonical JSON exceeds the maximum byte size.")
    try:
        return len(value.encode("utf-8", "strict")) + 2
    except UnicodeEncodeError as exc:
        raise ValidationError("JSON strings must contain Unicode scalar values.") from exc


def _json_number_size(value):
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValidationError("JSON integers must fit the interoperable safe-integer range.")
        return 1
    if not math.isfinite(value):
        raise ValidationError("JSON numbers must be finite.")
    # ECMAScript/JCS uses decimal integer notation for integral binary64 values
    # from 1e-6 through values below 1e21. Reject unsafe integer tokens here
    # without invoking the serializer once per scalar in large input trees.
    if value.is_integer() and MAX_SAFE_INTEGER < abs(value) < 1e21:
        raise ValidationError("JCS integer-form numbers must fit the interoperable safe-integer range.")
    return 1


def _validate_json_object(value, seen, depth, budget, max_bytes):
    _enter_container(value, seen)
    try:
        _add_size(budget, 2, max_bytes)
        for index, (key, child) in enumerate(value.items()):
            if not isinstance(key, str):
                raise ValidationError("JSON object keys must be strings.")
            if index:
                _add_size(budget, 1, max_bytes)
            _validate_json(key, seen, depth, budget, max_bytes)
            _add_size(budget, 1, max_bytes)
            _validate_json(child, seen, depth + 1, budget, max_bytes)
    finally:
        seen.remove(id(value))


def _validate_json_array(value, seen, depth, budget, max_bytes):
    _enter_container(value, seen)
    try:
        _add_size(budget, 2, max_bytes)
        for index, child in enumerate(value):
            if index:
                _add_size(budget, 1, max_bytes)
            _validate_json(child, seen, depth + 1, budget, max_bytes)
    finally:
        seen.remove(id(value))


def _enter_container(value, seen):
    _guard_cycle(value, seen)


def _add_size(budget, size, max_bytes):
    if budget is None:
        return
    budget[0] += size
    if budget[0] > max_bytes:
        raise ValidationError("Canonical JSON exceeds the maximum byte size.")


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


def json_value(value):
    """Return a detached JSON tree from the package's immutable containers."""
    return _plain_json(value)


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
