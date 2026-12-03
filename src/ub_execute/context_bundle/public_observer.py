"""Deliver authorized context through a separately composed host observer."""

from .delivery_witness import HostBoundDeliveryWitnessVerifier
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes
from .public_delivery import _base
from .public_planning import _closed
from .public_source_delivery import _source_records


def _authority(runtime):
    authority = getattr(runtime, "context_recipient_authority", None)
    verifier = getattr(runtime, "context_delivery_verifier", None)
    if (not isinstance(verifier, HostBoundDeliveryWitnessVerifier)
            or verifier.recipient_verifier is not authority
            or not callable(getattr(authority, "observer", None))
            or not callable(getattr(authority, "close_channel", None))):
        raise AuthorityError("Observed delivery needs a composed host recipient authority.")
    return authority


def _read_lease(runtime, kind, request):
    """Hold read authority without holding a recipient or authority-service mutex.

    The host must create an active token under a short transaction, release
    its mutex before yielding, and fence revocation until token release. It
    must not retain a mutex needed by recipient admission.
    """
    host = getattr(runtime, "context_observed_read_host", None)
    if not callable(getattr(host, "admit_observed_read", None)):
        raise AuthorityError("Observed delivery needs a host read-authority lease.")
    return host.admit_observed_read(kind, request)


def _check_read_lease(lease, kind, request):
    digest = sha256_bytes(canonical_json({"kind": kind, "request": request}))
    if (getattr(lease, "guarantee", None) != "logical_token_through_delivery"
            or getattr(lease, "request_sha256", None) != digest
            or not callable(getattr(lease, "current", None)) or lease.current() is not True):
        raise AuthorityError("The host did not hold the exact observed read authority.")


def _abort_observation(authority, identity):
    try:
        authority.close_channel(sha256_bytes(canonical_json(identity)))
    except Exception as exc:
        raise AuthorityError("The host could not finish recipient channel cleanup.") from exc


def observe_page(runtime, request):
    request = json_value(request)
    _closed(request, {"run_id", "page"})
    page_request = request["page"]
    _closed(page_request, {"stream", "task_id", "revision_sha256", "packet_sha256", "page_index",
                           "page_bytes", "target", "operation_id", "receipt"})
    if not isinstance(request["run_id"], str) or not request["run_id"].strip():
        raise ValidationError("Observed delivery needs a run ID.")
    authority = _authority(runtime)
    result = None
    try:
        with _read_lease(runtime, "page", request) as lease:
            _check_read_lease(lease, "page", request)
            result = _observe_page(runtime, request, page_request, authority, lease)
            _check_read_lease(lease, "page", request)
        return result
    except BaseException:
        if result is not None:
            _abort_observation(authority, result["identity"])
        raise


def _observe_page(runtime, request, page_request, authority, lease):
    verifier, principal, identity, content = _authorized_page(runtime, request, page_request, lease)
    observer = authority.observer(sha256_bytes(canonical_json(identity)))
    _check_read_lease(lease, "page", request)
    try:
        witness = observer.deliver(identity, content)
        _check_read_lease(lease, "page", request)
        if verifier._host_verifier.verify_receipt(page_request["receipt"]) != principal:
            raise AuthorityError("The recipient principal changed during observed delivery.")
    except BaseException:
        _abort_observation(authority, identity)
        raise
    return {"identity": identity, "witness": witness}


def _authorized_page(runtime, request, page_request, lease):
    verifier, principal, base, _, _, packet, _, _ = _base(runtime, {**page_request, "run_id": request["run_id"]})
    if (getattr(lease, "recipient_principal_id", None), getattr(lease, "recipient_issuer", None)) != (
            principal.principal_id, principal.issuer):
        raise AuthorityError("The observed read lease names another recipient.")
    page = runtime.context_task_page(page_request)
    if (page.get("task_id") != packet.task_id or page.get("packet_sha256") != base["packet_sha256"]
            or page.get("revision_sha256") != base["revision_sha256"]
            or page.get("page_index") != page_request["page_index"]):
        raise AuthorityError("The authorized page changed before observed delivery.")
    identity = {**base, "page_index": page["page_index"], "page_sha256": page["page_sha256"]}
    return verifier, principal, identity, page["content"]


def observe_source(runtime, request):
    request = json_value(request)
    _closed(request, {"run_id", "task_id", "packet_sha256", "page_bytes", "source"})
    source_request = request["source"]
    _closed(source_request, {"stream", "source_id", "revision_sha256", "target", "operation_id", "receipt"})
    if not isinstance(request["run_id"], str) or not request["run_id"].strip():
        raise ValidationError("Observed delivery needs a run ID.")
    authority = _authority(runtime)
    result = None
    try:
        with _read_lease(runtime, "source", request) as lease:
            _check_read_lease(lease, "source", request)
            result = _observe_source(runtime, request, source_request, authority, lease)
            _check_read_lease(lease, "source", request)
        return result
    except BaseException:
        if result is not None:
            _abort_observation(authority, result["identity"])
        raise


def _observe_source(runtime, request, source_request, authority, lease):
    verifier, principal, identity, raw = _authorized_source(runtime, request, source_request, lease)
    observer = authority.observer(sha256_bytes(canonical_json(identity)))
    _check_read_lease(lease, "source", request)
    try:
        witness = observer.deliver_source(identity, raw)
        _check_read_lease(lease, "source", request)
        if verifier._host_verifier.verify_receipt(source_request["receipt"]) != principal:
            raise AuthorityError("The recipient principal changed during observed delivery.")
    except BaseException:
        _abort_observation(authority, identity)
        raise
    return {"identity": identity, "witness": witness}


def _authorized_source(runtime, request, source_request, lease):
    common = {"run_id": request["run_id"], "stream": source_request["stream"],
              "task_id": request["task_id"], "revision_sha256": source_request["revision_sha256"],
              "packet_sha256": request["packet_sha256"], "page_bytes": request["page_bytes"],
              "receipt": source_request["receipt"]}
    verifier, principal, base, _, snapshot, packet, _, _ = _base(runtime, common)
    if (getattr(lease, "recipient_principal_id", None), getattr(lease, "recipient_issuer", None)) != (
            principal.principal_id, principal.issuer):
        raise AuthorityError("The observed read lease names another recipient.")
    source = _source_records(snapshot, packet).get(source_request["source_id"])
    if source is None:
        raise ValidationError("Observed delivery needs a required task source.")
    result = runtime.context_source_read(source_request)
    if (result.get("source_ref") != source.reference().to_mapping()
            or result.get("revision_sha256") != base["revision_sha256"]
            or not isinstance(result.get("content"), str)):
        raise AuthorityError("The authorized source changed before observed delivery.")
    identity = {**base, "source_ref": result["source_ref"], "artifact_ref": result["artifact_ref"]}
    return verifier, principal, identity, result["content"].encode("utf-8")
