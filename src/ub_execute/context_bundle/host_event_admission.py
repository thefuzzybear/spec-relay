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
    "task_map_amended": "context_task_map_amend",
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


def _active_task_leases(events, task_map):
    """Protect started task IDs and active paths from authenticated run events."""
    tasks = {task.task_id: task for task in task_map.tasks}
    states = {}
    transitions = {"context_task_claimed": (None, "claimed"),
                   "context_task_submitted": ("claimed", "submitted"),
                   "context_task_accepted": ("submitted", "accepted")}
    for event in events[1:]:
        event_type = event.get("event_type") if isinstance(event, Mapping) else None
        transition = transitions.get(event_type)
        payload = event.get("payload") if isinstance(event, Mapping) else None
        task_id = payload.get("task_id") if isinstance(payload, Mapping) else None
        if (transition is None or task_id not in tasks or states.get(task_id) != transition[0]):
            raise AuthorityError("The run history has an invalid task lifecycle sequence.")
        states[task_id] = transition[1]
    active = {task_id for task_id, state in states.items() if state in {"claimed", "submitted"}}
    return tuple(sorted(set(states) | {path for task_id in active for path in tasks[task_id].paths}))


class _TaskMapHistoryLease:
    guarantee = "through_commit"

    def __init__(self, owner, token, initial, task_map, active_leases, plan_stream, plan_head, run_id, run_head, map_head):
        self.owner, self.token, self.task_map = owner, token, task_map
        self.initial, self.active_leases = initial, active_leases
        self.plan_stream, self.plan_head, self.run_id, self.run_head, self.map_head = (
            plan_stream, plan_head, run_id, run_head, map_head)
        self._active = True
        self._successor = None

    def current(self):
        if not self._active:
            return False
        self.owner.planning._check_state()
        self.owner.event_service._check_store_protection()
        store = self.owner.planning.authority._store
        return (self.owner.provider.check_operation_lease(self.token) is True
                and store.read_head(self.plan_stream) == self.plan_head
                and store.read_head("context-run:" + self.run_id) == self.run_head
                and store.read_head("context-task-map:" + self.run_id) == self.map_head)

    def finish_successor(self, event):
        """Record the exact event committed while the original lease was held.

        A later expiry or a subsequent map change must not turn a completed
        durable commit into an apparent failure.
        """
        expected_revision = 1 if self.map_head is None else self.map_head.revision + 1
        expected_parent = None if self.map_head is None else self.map_head.digest
        if (not self._active or self._successor is not None
                or event.stream != "context-task-map:" + self.run_id or event.event_type != "task_map_amended"
                or event.revision != expected_revision
                or event.parent_sha256 != expected_parent or not _is_sha(event.event_sha256)):
            raise AuthorityError("The committed task map successor does not match the held lease.")
        self._successor = event.event_sha256

    def finished_current(self):
        if self._successor is None:
            return self.current()
        return self._active


class LocalTaskMapHistoryAdmission:
    """Fence a run's authenticated task-map history and current heads."""

    def __init__(self, planning, event_service):
        from .host_event_commit import HostContextEventCommitService
        from .host_planning_runtime import HostPlanningRuntimeComposition

        if (not isinstance(planning, HostPlanningRuntimeComposition)
                or not isinstance(event_service, HostContextEventCommitService)
                or event_service.authority_verifier is not planning.authority):
            raise AuthorityError("Task map admission needs the exact protected planning and event hosts.")
        provider = planning.runtime.context_authority_provider
        grant = getattr(provider, "principal_grant", None)
        if (planning.authority._host_verifier is not provider or grant is None
                or not all(callable(getattr(provider, name, None)) for name in (
                    "acquire_host_task_map_binding", "check_operation_lease", "release_operation_lease",
                    "recover_operation_lease"))):
            raise AuthorityError("Task map admission needs the protected host authority principal.")
        self.planning, self.event_service, self.provider = planning, event_service, provider
        self.host_principal_id = grant.principal_id

    def publish_amendment(self, run_id, plan_stream, *, implementation_area_paths, amendment,
                          target, receipt, operation_id):
        """Publish a routine amendment under the authenticated host fences."""
        from .task_map import publish_authenticated_task_map_amendment

        with self.admit(run_id, plan_stream, implementation_area_paths=implementation_area_paths) as lease:
            candidate, result = publish_authenticated_task_map_amendment(
                lease.initial, amendment, verifier=self.planning.authority,
                stream="context-task-map:" + run_id, target=target, receipt=receipt,
                idempotency_key=operation_id, active_leases=lease.active_leases,
                precommit_check=lease.current)
            if not result.replayed:
                lease.finish_successor(result.event)
            return candidate, result

    @contextmanager
    def admit(self, run_id, plan_stream, *, implementation_area_paths):
        from .task_map import TaskMapRevisionV1, replay_authenticated_task_map

        if (not isinstance(run_id, str) or not run_id or len(run_id) > 128
                or not isinstance(plan_stream, str) or not plan_stream.strip()
                or not isinstance(implementation_area_paths, tuple) or not implementation_area_paths):
            raise ValidationError("Task map admission needs a run, plan stream, and host-selected implementation area.")
        self.planning._check_state()
        history = self.event_service._history_snapshot(run_id, "context-run:" + run_id)
        events, proofs = history.get("events"), history.get("proofs")
        if (not isinstance(events, list) or not events or events[0].get("event_type") != "runtime_initialized"
                or not isinstance(proofs, list)):
            raise AuthorityError("Task map admission needs an authenticated run genesis.")
        genesis = events[0]
        payload = genesis.get("payload", {})
        proof = next((item for item in proofs if item.get("event_sha256") == genesis.get("event_sha256")), None)
        if not isinstance(proof, Mapping) or not isinstance(proof.get("receipt"), Mapping):
            raise AuthorityError("Task map admission needs the exact genesis receipt.")
        runtime = self.planning.runtime
        state = runtime._context_planning_state(plan_stream)
        snapshot = runtime._context_planning_snapshot(plan_stream)
        if (payload.get("run_id") != run_id or state.get("frozen") is not True
                or state.get("event_head_sha256") != payload.get("freeze_event_sha256")
                or snapshot.review_content_sha256 != payload.get("approved_bundle_sha256")):
            raise AuthorityError("Task map admission needs the run's exact frozen plan.")
        initial = TaskMapRevisionV1.from_snapshot(snapshot, implementation_area_paths=implementation_area_paths)
        stream = "context-task-map:" + run_id
        task_map, map_head = replay_authenticated_task_map(initial, verifier=self.planning.authority, stream=stream)
        store = self.planning.authority._store
        rows = store.bounded_authority_transitions(stream, max_rows=4096, max_bytes=64 * 1024 * 1024)
        receipts = [json_value(item["receipt"]) for item in proofs] + [json_value(row["receipt"]) for row in rows]
        receipts.sort(key=lambda item: item["receipt_id"])
        ids = tuple(item["receipt_id"] for item in receipts)
        if len(ids) != len(set(ids)):
            raise AuthorityError("Task map admission needs unique event receipts.")
        descriptors = [{"receipt_id": item["receipt_id"], "receipt_sha256": sha256_bytes(canonical_json(item))}
                       for item in receipts]
        plan_head = store.read_head(plan_stream)
        run_head = store.read_head("context-run:" + run_id)
        if (plan_head is None or plan_head.digest != payload["freeze_event_sha256"] or run_head is None
                or history.get("head") != {"revision": run_head.revision, "event_sha256": run_head.digest}):
            raise AuthorityError("The plan or run changed during task map admission.")
        identity = {"run_id": run_id, "plan_stream": plan_stream, "plan_head": plan_head.digest,
                    "run_head": run_head.digest, "map_head": None if map_head is None else map_head.digest,
                    "initial_map_sha256": initial.map_sha256, "task_map_sha256": task_map.map_sha256}
        digest = sha256_bytes(canonical_json(identity))
        operation_id = "task-map-binding-" + uuid.uuid4().hex
        request = {"run_id": run_id, "map_stream": stream, "history_sha256": digest,
                   "receipts": descriptors, "operation": "context_task_map.binding", "operation_id": operation_id}
        token = None
        try:
            token = self.provider.acquire_host_task_map_binding(
                run_id=run_id, map_stream=stream, history_sha256=digest,
                receipts=descriptors, operation_id=operation_id)
            if (not isinstance(token, Mapping) or token.get("operation_kind") != "host_history_disclosure"
                    or token.get("deadline_semantics") != "recovery_alert_only"
                    or token.get("operation_id") != operation_id or token.get("run_id") != run_id
                    or token.get("map_stream") != stream or token.get("history_sha256") != digest
                    or token.get("target_sha256") != digest or token.get("operation_sha256") != sha256_bytes(canonical_json(request))
                    or token.get("principal_id") != self.host_principal_id or tuple(token.get("receipt_ids", ())) != ids
                    or not isinstance(token.get("run_dependency_receipt_ids"), list)
                    or len(token["run_dependency_receipt_ids"]) < 2):
                raise AuthorityError("The host did not fence the exact task map receipt set.")
            active_leases = _active_task_leases(events, task_map)
            lease = _TaskMapHistoryLease(self, token, initial, task_map, active_leases,
                                         plan_stream, plan_head, run_id, run_head, map_head)
            if lease.current() is not True:
                raise AuthorityError("The task map history changed during admission.")
            try:
                yield lease
                if lease.finished_current() is not True:
                    raise AuthorityError("The task map history changed during the operation.")
            finally:
                lease._active = False
        except BaseException:
            if token is None:
                try:
                    recovered = self.provider.recover_operation_lease(operation_id)
                    candidate = recovered.get("lease") if recovered.get("status") == "held" else None
                    if (isinstance(candidate, Mapping) and candidate.get("operation_id") == operation_id
                            and candidate.get("history_sha256") == digest and candidate.get("map_stream") == stream
                            and candidate.get("operation_sha256") == sha256_bytes(canonical_json(request))
                            and candidate.get("principal_id") == self.host_principal_id):
                        token = candidate
                except Exception:
                    pass
            raise
        finally:
            if isinstance(token, Mapping):
                self.provider.release_operation_lease(token, status="released", event_sha256=None)


class LocalRecipientBindingAdmission:
    """Bind a Codex recipient to a verified run, frozen plan, and exact context.

    The isolated host must resolve the exact signed page or source read for
    the recipient. This adapter checks and fences that read through delivery.
    """

    def __init__(self, planning, event_service, *, resolve_authorized_read):
        from .host_event_commit import HostContextEventCommitService
        from .host_planning_runtime import HostPlanningRuntimeComposition
        if (not isinstance(planning, HostPlanningRuntimeComposition)
                or not isinstance(event_service, HostContextEventCommitService)
                or event_service.authority_verifier is not planning.authority
                or not callable(resolve_authorized_read)):
            raise AuthorityError("Recipient admission needs the exact protected planning and event hosts.")
        provider = planning.runtime.context_authority_provider
        grant = getattr(provider, "principal_grant", None)
        if (planning.authority._host_verifier is not provider or grant is None
                or not all(callable(getattr(provider, name, None)) for name in (
                    "acquire_host_recipient_binding", "check_operation_lease", "release_operation_lease",
                    "recover_operation_lease"))):
            raise AuthorityError("Recipient admission needs the protected host authority principal.")
        self.planning, self.event_service, self.provider = planning, event_service, provider
        self.host_principal_id = grant.principal_id
        self.resolve_authorized_read = resolve_authorized_read

    @contextmanager
    def admit_binding(self, identity, thread_id):
        identity = json_value(identity)
        if not isinstance(identity, dict) or not isinstance(thread_id, str) or not thread_id.strip() or len(thread_id) > 256:
            raise ValidationError("Recipient admission needs an exact context identity and thread.")
        run_id = identity.get("run_id")
        if not isinstance(run_id, str) or not run_id or len(run_id) > 128:
            raise ValidationError("Recipient admission needs a bounded run ID.")
        self.planning._check_state()
        history = self.event_service._history_snapshot(run_id, "context-run:" + run_id)
        self._validate_context(identity, history)
        read = json_value(self.resolve_authorized_read(identity, thread_id))
        recipient_receipt = self._validate_authorized_read(identity, read)
        digest = sha256_bytes(canonical_json(history))
        identity_sha = sha256_bytes(canonical_json(identity))
        try:
            receipts = sorted((json_value(proof["receipt"]) for proof in history["proofs"]),
                              key=lambda item: item["receipt_id"])
            ids = tuple(item["receipt_id"] for item in receipts)
        except (KeyError, TypeError, ValueError) as exc:
            raise AuthorityError("Recipient admission needs exact authenticated run receipts.") from exc
        if not ids or len(ids) != len(set(ids)):
            raise AuthorityError("Recipient admission needs unique run receipts.")
        descriptors = [{"receipt_id": item["receipt_id"], "receipt_sha256": sha256_bytes(canonical_json(item))}
                       for item in receipts]
        operation_id = "recipient-binding-" + uuid.uuid4().hex
        request = {"run_id": run_id, "history_sha256": digest, "receipts": descriptors,
                   "operation": "context_recipient.binding", "operation_id": operation_id,
                   "identity_sha256": identity_sha, "thread_id": thread_id,
                   "recipient_receipt": recipient_receipt, "recipient_principal_id": identity["principal_id"],
                   "recipient_issuer": identity["issuer"]}
        token = None
        try:
            token = self.provider.acquire_host_recipient_binding(
                run_id=run_id, history_sha256=digest, receipts=descriptors,
                identity_sha256=identity_sha, thread_id=thread_id, operation_id=operation_id,
                recipient_receipt=recipient_receipt, recipient_principal_id=identity["principal_id"],
                recipient_issuer=identity["issuer"])
            if (not isinstance(token, Mapping) or token.get("operation_kind") != "host_history_disclosure"
                    or token.get("deadline_semantics") != "recovery_alert_only"
                    or token.get("operation_id") != operation_id or token.get("run_id") != run_id
                    or token.get("history_sha256") != digest or token.get("target_sha256") != digest
                    or token.get("identity_sha256") != identity_sha or token.get("thread_id") != thread_id
                    or token.get("operation_sha256") != sha256_bytes(canonical_json(request))
                    or token.get("principal_id") != self.host_principal_id or tuple(token.get("receipt_ids", ())) != ids
                    or token.get("recipient_receipt_id") != recipient_receipt.get("receipt_id")
                    or token.get("recipient_principal_id") != identity["principal_id"]
                    or token.get("recipient_issuer") != identity["issuer"]
                    or not isinstance(token.get("run_dependency_receipt_ids"), list)
                    or len(token["run_dependency_receipt_ids"]) < 2):
                raise AuthorityError("The host recipient lease does not bind the exact run and thread.")
            fresh = self.event_service._history_snapshot(run_id, "context-run:" + run_id)
            if canonical_json(fresh) != canonical_json(history):
                raise AuthorityError("The run history changed during recipient admission.")
            self._validate_context(identity, fresh)
            if self._validate_authorized_read(identity, read) != recipient_receipt:
                raise AuthorityError("The recipient read changed during binding.")
            plan_head = self.planning.authority._store.read_head(identity["stream"])
            run_head = self.event_service.store.read_head("context-run:" + run_id)
            if (plan_head is None or plan_head.digest != identity["revision_sha256"] or run_head is None
                    or history.get("head") != {"revision": run_head.revision, "event_sha256": run_head.digest}):
                raise AuthorityError("The run or plan head changed during recipient admission.")
            lease = _RecipientDependencyLease(self, token, identity_sha, thread_id,
                                              identity["stream"], plan_head, run_id, run_head)
            if lease.current() is not True:
                raise AuthorityError("The host recipient dependencies are no longer current.")
            try:
                yield lease
                if lease.current() is not True:
                    raise AuthorityError("The host recipient dependencies changed during delivery.")
            finally:
                lease.active = False
        except BaseException:
            if token is None:
                try:
                    recovered = self.provider.recover_operation_lease(operation_id)
                    candidate = recovered.get("lease") if recovered.get("status") == "held" else None
                    if (isinstance(candidate, Mapping) and candidate.get("operation_id") == operation_id
                            and candidate.get("identity_sha256") == identity_sha
                            and candidate.get("thread_id") == thread_id
                            and candidate.get("history_sha256") == digest
                            and candidate.get("operation_sha256") == sha256_bytes(canonical_json(request))
                            and candidate.get("principal_id") == self.host_principal_id):
                        token = candidate
                except Exception:
                    pass
            raise
        finally:
            if isinstance(token, Mapping):
                self.provider.release_operation_lease(token, status="released", event_sha256=None)

    def _validate_authorized_read(self, identity, read):
        if (not isinstance(read, dict) or set(read) != {"kind", "request"}
                or read["kind"] not in {"page", "source"} or not isinstance(read["request"], dict)):
            raise AuthorityError("Recipient binding needs an exact authorized read.")
        request = read["request"]
        receipt = request.get("receipt")
        if not isinstance(receipt, dict):
            raise AuthorityError("Recipient binding needs the signed read receipt.")
        principal = self.provider.verify_receipt(receipt)
        if (getattr(principal, "principal_id", None), getattr(principal, "issuer", None)) != (
                identity["principal_id"], identity["issuer"]):
            raise AuthorityError("The authorized read names another recipient.")
        runtime = self.planning.runtime
        if read["kind"] == "page":
            if "page_index" not in identity:
                raise AuthorityError("The authorized read is not for this context page.")
            result = runtime.context_task_page(request)
            for field in ("stream", "task_id", "revision_sha256", "packet_sha256", "page_bytes", "page_index", "page_sha256"):
                if result.get(field) != identity[field]:
                    raise AuthorityError("The authorized read differs from the recipient page.")
        else:
            if "source_ref" not in identity:
                raise AuthorityError("The authorized read is not for this source.")
            from .identity import RecordRef
            fields = {"stream", "source_id", "revision_sha256", "target", "operation_id", "receipt"}
            reference = RecordRef.from_value(identity["source_ref"])
            source_read = {"stream": identity["stream"], "source_ref": identity["source_ref"],
                           "revision_sha256": identity["revision_sha256"], "artifact_ref": identity["artifact_ref"]}
            state = runtime._context_planning_state(identity["stream"])
            snapshot = runtime._context_planning_snapshot(identity["stream"])
            if set(request) != fields:
                raise AuthorityError("The authorized read differs from the recipient source.")
            target = _target(request["target"])
            if (request["stream"] != identity["stream"] or request["source_id"] != reference.id
                    or request["revision_sha256"] != identity["revision_sha256"]
                    or target.action != "context_source_read" or target.workflow_stream != identity["stream"]
                    or target.target_record_ref != reference
                    or target.scope != ("context:source:" + sha256_bytes(canonical_json(source_read)),)
                    or target.policy_sha256 != getattr(runtime, "context_planning_authority_policy", None)
                    or target.graph_binding_sha256 != snapshot.foundation.strict_graph_sha256
                    or target.expected_parent_revision != state["event_revision"]
                    or target.expected_state_head_sha256 != state["event_head_sha256"]
                    or receipt.get("operation_sha256") != authority_operation_sha256(target, "context_source_read", source_read)):
                raise AuthorityError("The authorized read differs from the recipient source.")
            runtime._context_planning_store().verify(receipt, target, idempotency_key=request["operation_id"])
        return json_value(receipt)

    def _validate_context(self, identity, history):
        from .context import ContextDeliveryPolicyV1, build_task_briefing, continue_task_briefing
        from .identity import RecordRef
        from .public_source_delivery import _artifact, _budget, _source_records

        common = {"run_id", "stream", "task_id", "revision_sha256", "packet_sha256", "page_bytes", "principal_id", "issuer"}
        page = set(identity) == common | {"page_index", "page_sha256"}
        source = set(identity) == common | {"source_ref", "artifact_ref"}
        if (not (page or source) or any(not isinstance(identity[key], str) or not identity[key].strip() or len(identity[key]) > 256
                                       for key in ("stream", "task_id", "principal_id", "issuer"))
                or type(identity["page_bytes"]) is not int or not 1024 <= identity["page_bytes"] <= 65536
                or not _is_sha(identity["revision_sha256"]) or not _is_sha(identity["packet_sha256"])):
            raise ValidationError("Recipient admission needs an exact bounded context identity.")
        events = history.get("events") if isinstance(history, Mapping) else None
        if (not isinstance(events, list) or not events or events[0].get("event_type") != "runtime_initialized"
                or not isinstance(events[0].get("payload"), Mapping)):
            raise AuthorityError("Recipient admission needs an authenticated run genesis.")
        genesis = events[0]["payload"]
        runtime = self.planning.runtime
        state = runtime._context_planning_state(identity["stream"])
        if (genesis.get("run_id") != identity["run_id"] or genesis.get("freeze_event_sha256") != identity["revision_sha256"]
                or state.get("frozen") is not True or state.get("event_head_sha256") != identity["revision_sha256"]):
            raise AuthorityError("Recipient context does not match the run's frozen plan.")
        snapshot = runtime._context_planning_snapshot(identity["stream"])
        if genesis.get("approved_bundle_sha256") != snapshot.review_content_sha256:
            raise AuthorityError("Recipient context does not match the approved bundle.")
        policy = ContextDeliveryPolicyV1(page_bytes=identity["page_bytes"], max_pages=1024)
        packet = build_task_briefing(snapshot, identity["task_id"], revision_sha256=identity["revision_sha256"], policy=policy)
        if packet.packet_sha256 != identity["packet_sha256"] or not packet.required_complete or packet.coverage_gaps:
            raise AuthorityError("Recipient context does not match a complete task packet.")
        if page:
            selected = continue_task_briefing(snapshot, identity["task_id"], revision_sha256=identity["revision_sha256"],
                packet_sha256=packet.packet_sha256, page_index=identity["page_index"], policy=policy)
            if identity["page_sha256"] != selected.content_sha256:
                raise AuthorityError("Recipient page does not match the task packet.")
        else:
            reference = RecordRef.from_value(identity["source_ref"])
            record = _source_records(snapshot, packet).get(reference.id)
            if record is None or record.reference() != reference or _artifact(record, _budget(runtime))[1] != identity["artifact_ref"]:
                raise AuthorityError("Recipient source does not match the required task source.")


class _RecipientDependencyLease:
    guarantee = "through_operation"

    def __init__(self, owner, token, identity_sha256, thread_id, plan_stream, plan_head, run_id, run_head):
        self.owner, self.token = owner, token
        self.identity_sha256, self.thread_id = identity_sha256, thread_id
        self.plan_stream, self.plan_head, self.run_id, self.run_head = plan_stream, plan_head, run_id, run_head
        self.active = True

    def current(self):
        if not self.active:
            return False
        self.owner.planning._check_state()
        self.owner.event_service._check_store_protection()
        return (self.owner.provider.check_operation_lease(self.token) is True
                and self.owner.planning.authority._store.read_head(self.plan_stream) == self.plan_head
                and self.owner.event_service.store.read_head("context-run:" + self.run_id) == self.run_head)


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
        if event_type == "task_map_amended":
            import re
            prefix = "context-task-map:"
            run_id = target.workflow_stream.removeprefix(prefix)
            valid_stream = (target.workflow_stream.startswith(prefix)
                            and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", run_id) is not None
                            and payload["operation_receipts"] == [])
        else:
            run_id = payload["payload"].get("run_id", "")
            valid_stream = isinstance(run_id, str) and target.workflow_stream == "context-run:" + run_id
        if (event_type not in _EVENT_ACTIONS or target.action != _EVENT_ACTIONS[event_type]
                or not valid_stream or not isinstance(payload["operation_id"], str)):
            raise AuthorityError("Context event IPC admission does not match the exact event target.")
        operation_sha = authority_operation_sha256(target, event_type, payload["payload"])
        if payload["receipt"].get("operation_sha256") != operation_sha:
            raise AuthorityError("Context event IPC receipt does not bind the exact payload.")
        return (payload["receipt"], target_mapping, payload["operation_id"], "write",
                event_type, run_id)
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
