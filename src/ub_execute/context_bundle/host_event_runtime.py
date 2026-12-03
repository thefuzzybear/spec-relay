"""Optional runtime adapter for host-owned context-run event IPC."""

from __future__ import annotations

from dataclasses import dataclass, replace
import re
import secrets
from typing import Any, Mapping

from .authority import AuthorityTarget, authority_operation_sha256
from .errors import AuthorityError
from .host_event_commit import verify_host_event_commit_proof
from .identity import json_value
from .storage import BundleEvent, BundleHead


_EVENT_ACTIONS = {
    "runtime_initialized": "context_run_create",
    "context_task_claimed": "context_task_claim",
    "context_task_submitted": "context_task_submit",
    "context_task_accepted": "context_task_accept",
}


class HostHistoryAuthorizer:
    """Obtain exact, current history receipts from the configured authority."""

    def __init__(self, provider, target):
        if (not callable(getattr(provider, "issue_authority_receipt", None))
                or not isinstance(target, AuthorityTarget)
                or not re.fullmatch(r"context-run:[A-Za-z0-9._-]{1,128}", target.workflow_stream)):
            raise AuthorityError("History authorization needs a provider and an exact run target.")
        self._provider = provider
        self._target = target
        self._run_id = target.workflow_stream.removeprefix("context-run:")

    def authorize_binding(self, run_id):
        if run_id != self._run_id:
            raise AuthorityError("History authorization does not permit this run.")
        target = replace(self._target, action="context_run_history_binding",
                         scope=("context:run-history-binding:" + run_id,),
                         expected_parent_revision=0, expected_state_head_sha256=None)
        return self._issue(target, "context_run_history_binding", {"run_id": run_id})

    def authorize_read(self, binding):
        if (not isinstance(binding, Mapping)
                or set(binding) != {"run_id", "stream", "history_sha256", "head"}
                or binding["run_id"] != self._run_id
                or binding["stream"] != self._target.workflow_stream
                or not _sha256(binding["history_sha256"])
                or not isinstance(binding["head"], Mapping)
                or set(binding["head"]) != {"revision", "event_sha256"}
                or type(binding["head"]["revision"]) is not int
                or binding["head"]["revision"] < 1
                or not _sha256(binding["head"]["event_sha256"])):
            raise AuthorityError("History authorization needs the exact run, digest, and head.")
        target = replace(self._target, action="context_run_history_read",
                         scope=("context:run-history-run:" + self._run_id,),
                         expected_parent_revision=binding["head"]["revision"],
                         expected_state_head_sha256=binding["head"]["event_sha256"])
        payload = {"run_id": self._run_id, "history_sha256": binding["history_sha256"],
                   "head": dict(binding["head"])}
        return self._issue(target, "context_run_history_read", payload)

    def _issue(self, target, action, payload):
        operation_id = "history-" + secrets.token_hex(16)
        receipt = self._provider.issue_authority_receipt(
            target.to_claim(), operation_id=operation_id,
            operation_sha256=authority_operation_sha256(target, action, payload),
        )
        return {"receipt": receipt, "target": target.to_claim(), "operation_id": operation_id}


def _sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class RemoteTransitionResult:
    event: BundleEvent
    replayed: bool


class HostEventRuntimeIPC:
    """Bridge task lifecycle code to authenticated host event commits.

    ``authorize_history_binding`` and ``authorize_history_read`` must return
    current host-authorized ``receipt``, ``target`` and ``operation_id`` fields.
    The service still performs its own event-specific admission while holding
    its lease through the durable commit. This adapter never accepts a client
    supplied admission result as proof.
    """

    def __init__(self, client, proof_verifier, *, authorize_history_binding,
                 authorize_history_read):
        if (not callable(getattr(client, "commit_context_event", None))
                or not callable(getattr(client, "history_read_binding", None))
                or not callable(getattr(client, "read_authenticated_history", None))
                or not callable(getattr(proof_verifier, "verify", None))
                or not callable(authorize_history_binding)
                or not callable(authorize_history_read)):
            raise AuthorityError("Host event IPC needs a client, pinned proof verifier, and current read authorizers.")
        self.client = client
        self.proof_verifier = proof_verifier
        self.authorize_history_binding = authorize_history_binding
        self.authorize_history_read = authorize_history_read

    def history(self, run_id: str):
        events, head, _proofs = self._history_snapshot(run_id)
        return events, head

    def _history_snapshot(self, run_id):
        binding_auth = _authorization(self.authorize_history_binding(run_id))
        binding = self.client.history_read_binding(
            run_id, binding_auth["receipt"], binding_auth["target"],
            operation_id=binding_auth["operation_id"],
        )
        read_auth = _authorization(self.authorize_history_read(binding))
        history = self.client.read_authenticated_history(
            run_id, read_auth["receipt"], read_auth["target"],
            operation_id=read_auth["operation_id"],
        )
        events, head = _verified_history(history, self.proof_verifier, run_id)
        return events, head, {proof["event_sha256"]: proof for proof in history["proofs"]}

    def commit_transition(self, receipt, target: AuthorityTarget, *, idempotency_key,
                          event_type, payload, state_writes=(), precommit_check=None,
                          operation_receipts=()):
        if event_type not in _EVENT_ACTIONS or not target.workflow_stream.startswith("context-run:"):
            raise AuthorityError("The IPC adapter accepts context-run events only.")
        if state_writes:
            raise AuthorityError("Remote context event commits do not support local state writes.")
        # This is an additional caller-side fence. The host independently
        # acquires and holds its event-specific admission through the commit.
        if precommit_check is not None and precommit_check() is not True:
            raise AuthorityError("The caller-side lifecycle lease is no longer current.")
        result = self.client.commit_context_event(
            receipt, target.to_claim(), operation_id=idempotency_key, event_type=event_type,
            payload=payload, operation_receipts=operation_receipts,
        )
        event = _verified_commit(result, self.proof_verifier, receipt, target,
                                 idempotency_key, event_type, payload)
        return RemoteTransitionResult(event, result["replayed"] is True)

    def commit_task_map_amendment(self, receipt, target: AuthorityTarget, *, run_id, idempotency_key, payload):
        """Submit one exact map event to the independently admitting host."""
        if (not isinstance(target, AuthorityTarget) or not isinstance(run_id, str)
                or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", run_id) is None
                or target.action != "context_task_map_amend"
                or target.workflow_stream != "context-task-map:" + run_id):
            raise AuthorityError("Task map IPC needs an exact run and amendment target.")
        result = self.client.commit_context_event(
            receipt, target.to_claim(), operation_id=idempotency_key,
            event_type="task_map_amended", payload=payload, operation_receipts=(),
        )
        event = _verified_commit(result, self.proof_verifier, receipt, target,
                                 idempotency_key, "task_map_amended", payload)
        return RemoteTransitionResult(event, result["replayed"] is True)

    def replay_transition(self, receipt, target, *, idempotency_key, event_type, event):
        if (not isinstance(event, BundleEvent) or event.idempotency_key != idempotency_key
                or event.event_type != event_type or event.stream != target.workflow_stream
                or target.action != _EVENT_ACTIONS.get(event_type)
                or target.expected_parent_revision != event.revision - 1
                or target.expected_state_head_sha256 != event.parent_sha256):
            raise AuthorityError("The remote replay does not match the retained event.")
        _events, _head, proofs = self._history_snapshot(event.payload["run_id"])
        proof = proofs.get(event.event_sha256)
        if (proof is None or proof["target"] != target.to_claim()
                or proof["receipt"] != json_value(receipt)
                or proof["operation_id"] != idempotency_key
                or proof["event_type"] != event_type):
            raise AuthorityError("The remote retry differs from its retained signed transition.")
        return self.commit_transition(
            receipt, target, idempotency_key=idempotency_key,
            event_type=event_type, payload=event.payload,
        )


def install_host_event_ipc(runtime, client, proof_verifier, *,
                           authorize_history_binding, authorize_history_read):
    """Opt a runtime into the host-owned event path without changing legacy APIs."""
    adapter = HostEventRuntimeIPC(
        client, proof_verifier,
        authorize_history_binding=authorize_history_binding,
        authorize_history_read=authorize_history_read,
    )
    runtime.context_host_event_ipc = adapter
    return adapter


def _authorization(value):
    if not isinstance(value, Mapping) or set(value) != {"receipt", "target", "operation_id"}:
        raise AuthorityError("History access needs an exact current host authorization.")
    if not isinstance(value["receipt"], Mapping) or not isinstance(value["target"], Mapping):
        raise AuthorityError("History authorization needs a signed receipt and exact target.")
    if not isinstance(value["operation_id"], str) or not value["operation_id"]:
        raise AuthorityError("History authorization needs a bounded operation ID.")
    return dict(value)


def _event(value):
    required = {"stream", "revision", "event_type", "payload", "idempotency_key",
                "created_at", "event_sha256", "parent_sha256"}
    if (not isinstance(value, Mapping) or set(value) != required
            or type(value["revision"]) is not int or type(value["created_at"]) not in {int, float}
            or not isinstance(value["stream"], str) or not isinstance(value["event_type"], str)
            or not isinstance(value["payload"], Mapping)
            or not isinstance(value["event_sha256"], str)):
        raise AuthorityError("The host returned an invalid context event mapping.")
    return BundleEvent(value["stream"], value["revision"], value["event_type"],
                       json_value(value["payload"]), value["idempotency_key"],
                       float(value["created_at"]), value["event_sha256"],
                       value["parent_sha256"])


def _verified_history(value, verifier, run_id):
    if (not isinstance(value, Mapping) or value.get("run_id") != run_id
            or value.get("stream") != "context-run:" + run_id
            or not isinstance(value.get("events"), list)
            or not isinstance(value.get("proofs"), list)
            or not isinstance(value.get("head"), Mapping)):
        raise AuthorityError("The host returned an invalid authenticated history envelope.")
    events = tuple(_event(item) for item in value["events"])
    if any(item.stream != value["stream"] for item in events):
        raise AuthorityError("A host history event is outside the authorized stream.")
    proofs = value["proofs"]
    if len(events) != len(proofs) or not events:
        raise AuthorityError("The host history does not have one proof per event.")
    by_event = {}
    for proof in proofs:
        verify_host_event_commit_proof(verifier, proof)
        by_event[proof["event_sha256"]] = proof
    if len(by_event) != len(events):
        raise AuthorityError("The host history contains duplicate or missing event proofs.")
    for event in events:
        proof = by_event.get(event.event_sha256)
        if (proof is None or proof["stream"] != event.stream
                or proof["revision"] != event.revision
                or proof["event_type"] != event.event_type
                or proof["payload"] != event.payload
                or proof["parent_sha256"] != event.parent_sha256
                or proof["operation_id"] != event.idempotency_key):
            raise AuthorityError("A host event proof does not bind its exact history event.")
    head = value["head"]
    if (set(head) != {"revision", "event_sha256"}
            or head["revision"] != events[-1].revision
            or head["event_sha256"] != events[-1].event_sha256):
        raise AuthorityError("The host history head does not match its final verified event.")
    # Validate the complete ordered parent chain, including genesis.
    for index, item in enumerate(events):
        if item.revision != index + 1 or item.parent_sha256 != (None if index == 0 else events[index - 1].event_sha256):
            raise AuthorityError("The host history event chain is incomplete or out of order.")
    return events, BundleHead(events[-1].stream, events[-1].revision,
                              events[-1].event_sha256, events[-1].parent_sha256)


def _verified_commit(value, verifier, receipt, target, operation_id, event_type, payload):
    if (not isinstance(value, Mapping) or set(value) != {"event", "proof", "replayed"}
            or type(value["replayed"]) is not bool):
        raise AuthorityError("The host commit response has an invalid schema.")
    event = _event(value["event"])
    proof = value["proof"]
    verify_host_event_commit_proof(verifier, proof)
    if (event.stream != target.workflow_stream
            or event.revision != proof["revision"]
            or event.event_type != proof["event_type"]
            or event.event_type != event_type
            or event.payload != json_value(payload)
            or event.parent_sha256 != proof["parent_sha256"]
            or proof["operation_id"] != operation_id
            or event.idempotency_key != proof["operation_id"]
            or proof["receipt"] != json_value(receipt)
            or proof["target"] != target.to_claim()
            or proof["event_sha256"] != event.event_sha256):
        raise AuthorityError("The host proof does not bind the exact requested transition.")
    return event
