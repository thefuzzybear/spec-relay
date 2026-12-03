"""Validate exact source bytes for host-owned Codex delivery."""

from .contracts import ArtifactReference
from .errors import AuthorityError, ValidationError
from .identity import RecordRef, sha256_bytes


def source_content(raw):
    if not isinstance(raw, bytes) or len(raw) > 65536:
        raise ValidationError("Source delivery needs bounded raw artifact bytes.")
    try:
        return {"encoding": "utf-8", "text": raw.decode("utf-8")}
    except UnicodeDecodeError as exc:
        raise ValidationError("Required source must contain UTF-8 text.") from exc


def validate_source_payload(identity, content):
    fields = {"run_id", "stream", "task_id", "revision_sha256", "packet_sha256", "page_bytes",
              "principal_id", "issuer", "source_ref", "artifact_ref"}
    if not isinstance(identity, dict) or set(identity) != fields or not isinstance(content, dict):
        raise ValidationError("Source observation needs an exact source identity and content.")
    for name in ("run_id", "stream", "task_id", "principal_id", "issuer"):
        if not isinstance(identity[name], str) or not identity[name].strip() or len(identity[name]) > 256:
            raise ValidationError("Source observation needs bounded recipient and task identities.")
    for name in ("revision_sha256", "packet_sha256"):
        value = identity[name]
        if not isinstance(value, str) or len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
            raise ValidationError("Source observation needs exact plan and packet digests.")
    if type(identity["page_bytes"]) is not int or not 1024 <= identity["page_bytes"] <= 65536:
        raise ValidationError("Source observation needs a bounded page size.")
    ref = RecordRef.from_value(identity["source_ref"])
    if ref.kind != "source" or not isinstance(identity["artifact_ref"], dict) or set(identity["artifact_ref"]) != {
            "digest", "media_type", "byte_length"}:
        raise ValidationError("Source observation needs exact source and artifact references.")
    artifact = ArtifactReference(**identity["artifact_ref"])
    if artifact.byte_length > 65536 or set(content) != {"encoding", "text"} or not isinstance(content["text"], str):
        raise ValidationError("Source delivery exceeds its supported artifact bounds.")
    try:
        if content["encoding"] == "utf-8" and len(content["text"]) <= 65536:
            raw = content["text"].encode("utf-8")
        else:
            raise ValidationError("Source delivery encoding is unsupported.")
    except (UnicodeEncodeError, ValueError) as exc:
        raise ValidationError("Source delivery encoding is invalid.") from exc
    if len(raw) != artifact.byte_length or sha256_bytes(raw) != artifact.digest:
        raise AuthorityError("The delivered source bytes differ from their artifact reference.")
    if source_content(raw) != content:
        raise ValidationError("Source delivery must use its canonical encoding.")
    return artifact.digest
