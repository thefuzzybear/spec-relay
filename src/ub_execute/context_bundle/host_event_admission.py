"""Bind host event IPC peers to durable local authority tokens."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Mapping
import uuid

from .authority import authority_operation_sha256
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes
from .public_planning import _target


_EVENT_ACTIONS = {
    "runtime_initialized": "context_run_create",
    "context_task_claimed": "context_task_claim",
    "context_task_submitted": "context_task_submit",
    "context_task_accepted": "context_task_accept",
}


class _HostRequestLease:
    guarantee = "through_disclosure"

    def __init__(self, provider, token, bindings):
        self.provider = provider
        self.token = token
        self.bindings = bindings

    def current(self):
        return self.provider.check_operation_lease(self.token) is True

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.provider.release_operation_lease(self.token, status="released", event_sha256=None)
        return False


class LocalAuthorityHostEventRequestAdmission:
    """Acquire a signed, durable receipt fence for each IPC response.

    ``providers_by_uid`` and ``principal_ids_by_uid`` are trusted host
    composition. The request UID comes from the IPC server's peer credential,
    while the identity comes from a currently verified signed receipt and must
    match the configured UID mapping.
    """

    def __init__(self, providers_by_uid: Mapping[int, object],
                 principal_ids_by_uid: Mapping[int, str]):
        if (not isinstance(providers_by_uid, Mapping) or not providers_by_uid
                or set(providers_by_uid) != set(principal_ids_by_uid)
                or any(type(uid) is not int or uid < 0 for uid in providers_by_uid)
                or any(not isinstance(principal, str) or not principal.strip()
                       for principal in principal_ids_by_uid.values())):
            raise ValidationError("Host event IPC needs exact peer UID and principal mappings.")
        for provider in providers_by_uid.values():
            if not all(callable(getattr(provider, name, None)) for name in (
                    "verify_receipt", "acquire_host_event_request",
                    "check_operation_lease", "release_operation_lease")):
                raise ValidationError("Every IPC principal needs the signed local authority provider.")
        self.providers = dict(providers_by_uid)
        self.principals = dict(principal_ids_by_uid)

    @contextmanager
    def __call__(self, *, peer_uid, request_id, nonce, operation, payload_sha256, payload):
        provider = self.providers.get(peer_uid)
        principal_id = self.principals.get(peer_uid)
        if provider is None or principal_id is None:
            raise AuthorityError("The authenticated IPC UID has no configured authority principal.")
        if not isinstance(payload, Mapping) or not _is_sha(payload_sha256):
            raise AuthorityError("Host event IPC admission needs the exact bounded payload.")
        expected_payload_sha = sha256_bytes(canonical_json(payload))
        if payload_sha256 != expected_payload_sha:
            raise AuthorityError("Host event IPC payload digest differs from its exact request.")
        receipt, target, receipt_operation_id, permission, event_type, run_id = _request_receipt(operation, payload)
        if receipt.get("operation_id") != receipt_operation_id or receipt.get("target") != target:
            raise AuthorityError("The IPC request receipt does not bind its exact operation and target.")
        verified = provider.verify_receipt(receipt)
        if verified.principal_id != principal_id:
            raise AuthorityError("The signed receipt principal does not match the authenticated peer UID.")
        request_sha = sha256_bytes(canonical_json({
            "peer_uid": peer_uid, "principal_id": principal_id,
            "request_id": request_id, "nonce": nonce, "operation": operation,
            "payload_sha256": payload_sha256, "receipt": receipt,
            "target": target, "permission": permission,
            "receipt_operation_id": receipt_operation_id,
            "event_type": event_type, "run_id": run_id,
        }))
        token = provider.acquire_host_event_request(
            peer_uid=peer_uid, principal_id=principal_id, request_id=request_id,
            nonce=nonce,
            operation=operation, payload_sha256=payload_sha256,
            receipt=receipt, target=target, permission=permission,
            receipt_operation_id=receipt_operation_id, event_type=event_type,
            run_id=run_id,
        )
        if (not isinstance(token, Mapping)
                or token.get("operation_kind") != "host_event_request"
                or token.get("external_peer_uid") != peer_uid
                or token.get("request_id") != request_id
                or token.get("nonce") != nonce
                or token.get("event_type") != event_type
                or token.get("run_id") != run_id
                or token.get("authority_principal_id") != principal_id
                or token.get("receipt_id") != receipt.get("receipt_id")
                or token.get("request_sha256") != request_sha):
            raise AuthorityError("The signed local authority lease does not bind the exact IPC request.")
        bindings = {
            "schema": "host-event-ipc-admission-v1", "peer_uid": peer_uid,
            "operation": operation, "payload_sha256": payload_sha256,
            "authority_principal_id": principal_id,
        }
        lease = _HostRequestLease(provider, dict(token), bindings)
        try:
            if lease.current() is not True:
                raise AuthorityError("The signed local authority IPC lease is not current.")
            yield lease
            if lease.current() is not True:
                raise AuthorityError("The signed local authority IPC lease changed before disclosure completed.")
        finally:
            # The provider's lease is released only after the IPC server sends
            # its response. A crashed process leaves a held, non-expiring fence.
            lease.__exit__(None, None, None)


class _HistoryDisclosureLease:
    guarantee = "through_disclosure"

    def __init__(self, provider, token, history_sha256, receipt_ids):
        self.provider, self.token = provider, token
        self.history_sha256, self.receipt_ids = history_sha256, receipt_ids

    def current(self):
        return self.provider.check_operation_lease(self.token) is True


class LocalAuthorityHostHistoryAdmission:
    """Fence the exact event-receipt set through history response delivery."""

    def __init__(self, provider, host_principal_id):
        if (not isinstance(host_principal_id, str) or not host_principal_id.strip()
                or not all(callable(getattr(provider, name, None)) for name in (
                    "acquire_host_history_disclosure", "check_operation_lease",
                    "release_operation_lease", "recover_operation_lease"))):
            raise ValidationError("History disclosure needs a trusted host authority principal.")
        self.provider, self.host_principal_id = provider, host_principal_id

    @contextmanager
    def __call__(self, run_id, history, operation):
        if (not isinstance(run_id, str) or not run_id or len(run_id) > 128
                or operation not in {"context_history.binding", "context_history.read"}
                or not isinstance(history, Mapping) or history.get("run_id") != run_id
                or history.get("stream") != "context-run:" + run_id
                or not isinstance(history.get("proofs"), list) or not history["proofs"]):
            raise AuthorityError("History disclosure needs the exact verified run history.")
        try:
            receipts = [json_value(proof["receipt"]) for proof in history["proofs"]]
            receipts.sort(key=lambda item: item["receipt_id"])
            receipt_ids = tuple(item["receipt_id"] for item in receipts)
        except (KeyError, TypeError, ValueError) as exc:
            raise AuthorityError("History disclosure has invalid event receipts.") from exc
        if (any(not isinstance(item, str) or not item for item in receipt_ids)
                or len(receipt_ids) != len(set(receipt_ids))):
            raise AuthorityError("History disclosure needs unique event receipts.")
        digest = sha256_bytes(canonical_json(history))
        operation_id = "host-history-disclosure-" + uuid.uuid4().hex
        descriptors = [{"receipt_id": item["receipt_id"], "receipt_sha256": sha256_bytes(canonical_json(item))}
                       for item in receipts]
        request_sha = sha256_bytes(canonical_json({"run_id": run_id, "history_sha256": digest,
            "receipts": descriptors, "operation": operation, "operation_id": operation_id}))
        token = None
        try:
            token = self.provider.acquire_host_history_disclosure(
                run_id=run_id, history_sha256=digest, receipts=descriptors,
                operation=operation, operation_id=operation_id)
            if (not isinstance(token, Mapping) or token.get("operation_kind") != "host_history_disclosure"
                    or token.get("deadline_semantics") != "recovery_alert_only"
                    or token.get("operation_id") != operation_id or token.get("run_id") != run_id
                    or token.get("history_sha256") != digest or tuple(token.get("receipt_ids", ())) != receipt_ids
                    or token.get("target_sha256") != digest or token.get("operation_sha256") != request_sha
                    or token.get("principal_id") != self.host_principal_id):
                raise AuthorityError("The host did not fence the exact history receipt set.")
            lease = _HistoryDisclosureLease(self.provider, token, digest, receipt_ids)
            if lease.current() is not True:
                raise AuthorityError("The host history disclosure lease is not current.")
            yield lease
            if lease.current() is not True:
                raise AuthorityError("The host history disclosure lease changed during delivery.")
        except BaseException:
            if token is None:
                try:
                    recovered = self.provider.recover_operation_lease(operation_id)
                    candidate = recovered.get("lease") if recovered.get("status") == "held" else None
                    if (isinstance(candidate, Mapping) and candidate.get("operation_id") == operation_id
                            and candidate.get("history_sha256") == digest
                            and candidate.get("principal_id") == self.host_principal_id):
                        token = candidate
                except Exception:
                    pass
            raise
        finally:
            if isinstance(token, Mapping):
                self.provider.release_operation_lease(token, status="released", event_sha256=None)


def _request_receipt(operation, payload):
    if operation == "context_event.commit":
        required = {"receipt", "target", "operation_id", "event_type", "payload", "operation_receipts"}
        if set(payload) != required or not isinstance(payload.get("receipt"), Mapping):
            raise AuthorityError("Context event IPC admission needs the exact commit request fields.")
        if not isinstance(payload.get("payload"), Mapping):
            raise AuthorityError("Context event IPC admission needs an exact event payload object.")
        target_mapping = payload["target"]
        target = _target(target_mapping)
        event_type = payload["event_type"]
        if (event_type not in _EVENT_ACTIONS or target.action != _EVENT_ACTIONS[event_type]
                or target.workflow_stream != "context-run:" + payload["payload"].get("run_id", "")
                or not isinstance(payload["operation_id"], str)):
            raise AuthorityError("Context event IPC admission does not match the exact event target.")
        operation_sha = authority_operation_sha256(target, event_type, payload["payload"])
        if payload["receipt"].get("operation_sha256") != operation_sha:
            raise AuthorityError("Context event IPC receipt does not bind the exact payload.")
        return (payload["receipt"], target_mapping, payload["operation_id"], "write",
                event_type, payload["payload"]["run_id"])
    if operation in {"context_history.binding", "context_history.read"}:
        if set(payload) != {"run_id", "receipt", "target", "operation_id"}:
            raise AuthorityError("Context history IPC admission needs the exact signed read request.")
        if not isinstance(payload.get("run_id"), str) or not payload["run_id"]:
            raise AuthorityError("Context history IPC admission needs a bounded run ID.")
        target = _target(payload["target"])
        stream = "context-run:" + payload["run_id"]
        action = ("context_run_history_binding" if operation == "context_history.binding"
                  else "context_run_history_read")
        if (not isinstance(payload["run_id"], str) or target.workflow_stream != stream
                or target.action != action or not isinstance(payload["receipt"], Mapping)):
            raise AuthorityError("Context history IPC admission differs from its exact run target.")
        if operation == "context_history.binding":
            binding = {"run_id": payload["run_id"]}
            if (target.scope != ("context:run-history-binding:" + payload["run_id"],)
                    or payload["receipt"].get("operation_sha256")
                    != authority_operation_sha256(target, "context_run_history_binding", binding)):
                raise AuthorityError("History binding receipt does not bind this exact run scope.")
        return payload["receipt"], payload["target"], payload["operation_id"], "read", action, payload["run_id"]
    raise AuthorityError("The host event IPC operation has no local authority mapping.")


def _is_sha(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)
