"""Exact run-event successor lease built on protected task-map admission.

This is an internal commit primitive. It does not decide whether a task may be
claimed, submitted, or accepted. A separate event-specific admission must
establish those lifecycle gates before it uses this lease.
"""

from __future__ import annotations

from .authority import authority_operation_sha256
from .errors import AuthorityError
from .identity import canonical_json, json_value, sha256_bytes


_EVENT_ACTIONS = {
    "context_task_claimed": "context_task_claim",
    "context_task_submitted": "context_task_submit",
    "context_task_accepted": "context_task_accept",
}


class HostRunTransitionLease:
    """Fence one exact authenticated event and its durable run-head successor.

    ``task_map_lease`` must be an already-entered lease from
    ``LocalTaskMapHistoryAdmission``. The caller owns and releases that lease.
    """

    guarantee = "through_commit"

    def __init__(self, task_map_lease, event_service, *, receipt, target,
                 operation_id, event_type, payload, operation_receipts=()):
        from .host_event_admission import _TaskMapHistoryLease
        from .public_planning import _target

        if (not isinstance(task_map_lease, _TaskMapHistoryLease)
                or not task_map_lease._active
                or event_service is not task_map_lease.owner.event_service
                or event_service.authority_verifier is not task_map_lease.owner.planning.authority
                or event_service.store.path != task_map_lease.owner.planning.authority._store.path):
            raise AuthorityError("A run transition needs an active protected task-map lease and event host.")
        if event_type not in _EVENT_ACTIONS or not isinstance(operation_id, str) or not operation_id:
            raise AuthorityError("The run transition type and operation ID are invalid.")
        if not isinstance(receipt, dict) or not isinstance(payload, dict) or operation_receipts != ():
            raise AuthorityError("A task transition needs an exact receipt, payload, and empty dependency set.")
        receipt = json_value(receipt)
        payload = json_value(payload)
        target = _target(target.to_claim() if hasattr(target, "to_claim") else target)
        stream = "context-run:" + task_map_lease.run_id
        head = task_map_lease.run_head
        if (target.action != _EVENT_ACTIONS[event_type] or target.workflow_stream != stream
                or receipt.get("target") != target.to_claim()
                or receipt.get("operation_id") != operation_id
                or receipt.get("operation_sha256")
                != authority_operation_sha256(target, event_type, payload)):
            raise AuthorityError("The run transition receipt does not bind the exact current event and parent.")

        self.task_map_lease = task_map_lease
        self.event_service = event_service
        self.receipt = receipt
        self.target = target
        self.operation_id = operation_id
        self.event_type = event_type
        self.payload = payload
        self.operation_receipts = ()
        self.stream = stream
        self.parent = head
        self.payload_sha256 = sha256_bytes(canonical_json(payload))
        self._successor = None
        self._active = True
        self._replay_event_sha256 = None
        retained = self._find_durable_transition()
        if retained is None:
            if (target.expected_parent_revision != head.revision
                    or target.expected_state_head_sha256 != head.digest):
                raise AuthorityError("A new run transition must bind the exact current parent head.")
        else:
            self._replay_event_sha256 = retained["event_sha256"]
            if self.current() is not True:
                raise AuthorityError("The retained run transition is not current under its host fences.")

    def __enter__(self):
        if self.current() is not True:
            raise AuthorityError("The run transition lease is not current.")
        return self

    def __exit__(self, *_args):
        # The enclosing task-map admission owns and releases the authority lease.
        self._active = False
        return False

    def current(self):
        lease = self.task_map_lease
        try:
            if not self._active or not self._base_fences_current():
                return False
            if self._receipt_revoked():
                return False
            current_head = lease.owner.planning.authority._store.read_head(self.stream)
            if self._successor is None:
                if self._replay_event_sha256 is not None:
                    return current_head == self.parent and self._find_durable_transition() is not None
                return current_head == self.parent
            return (current_head is not None
                    and current_head.revision == self.parent.revision + 1
                    and current_head.digest == self._successor
                    and current_head.parent_digest == self.parent.digest)
        except Exception:
            return False

    def _base_fences_current(self):
        lease = self.task_map_lease
        lease.owner.planning._check_state()
        self.event_service._check_store_protection()
        store = lease.owner.planning.authority._store
        return (lease._active
                and lease.owner.provider.check_operation_lease(lease.token) is True
                and store.read_head(lease.plan_stream) == lease.plan_head
                and store.read_head("context-task-map:" + lease.run_id) == lease.map_head)

    def _receipt_revoked(self):
        authority_store = self.task_map_lease.owner.planning.authority._store
        return (authority_store.authority_receipt_revoked(self.receipt["receipt_id"])
                or self.event_service.receipt_revoked(self.receipt["receipt_id"]))

    def precommit_check(self):
        return self._successor is None and self.current() is True

    def validate_event(self, *, receipt, target, event_type, payload, operation_receipts):
        from .public_planning import _target

        try:
            parsed_target = _target(target.to_claim() if hasattr(target, "to_claim") else target)
            return (self.precommit_check() is True
                    and receipt == self.receipt and parsed_target == self.target
                    and event_type == self.event_type and payload == self.payload
                    and operation_receipts == self.operation_receipts
                    and receipt.get("operation_sha256")
                    == authority_operation_sha256(parsed_target, event_type, payload))
        except Exception:
            return False

    def finish_successor(self, event):
        """Accept only the exact committed event and retained authority row."""
        from .history import RuntimeHistory

        from .storage import BundleEvent

        if not isinstance(event, BundleEvent):
            raise AuthorityError("The committed run successor must be a retained host event.")
        committed_head = self.task_map_lease.owner.planning.authority._store.read_head(self.stream)
        if (self._successor is not None or self._replay_event_sha256 is not None
                or not self._base_fences_current()
                or self._receipt_revoked()
                or committed_head is None or committed_head.revision != event.revision
                or committed_head.digest != event.event_sha256
                or committed_head.parent_digest != event.parent_sha256
                or event.stream != self.stream or event.event_type != self.event_type
                or event.revision != self.parent.revision + 1
                or event.parent_sha256 != self.parent.digest
                or event.idempotency_key != self.operation_id
                or event.payload != self.payload):
            raise AuthorityError("The committed run event differs from the exact held transition.")
        store = self.task_map_lease.owner.planning.authority._store
        traversal = RuntimeHistory(store, self.stream).traverse(
            target_sha256=event.event_sha256,
            max_records=4096, max_pages=256, max_bytes=64 * 1024 * 1024,
        )
        matches = [row for row in store.bounded_authority_transitions(
            self.stream, max_rows=4096, max_bytes=64 * 1024 * 1024,
        ) if row["idempotency_key"] == self.operation_id]
        if (traversal.head is None or traversal.head.digest != event.event_sha256
                or not traversal.events or traversal.events[-1].event_sha256 != event.event_sha256
                or len(matches) != 1):
            raise AuthorityError("The run successor lacks one durable authenticated transition.")
        transition = matches[0]
        intent = transition.get("operation_intent")
        if (transition.get("stream") != self.stream
                or transition.get("event_revision") != event.revision
                or transition.get("event_sha256") != event.event_sha256
                or transition.get("receipt") != self.receipt
                or transition.get("target") != self.target.to_claim()
                or transition.get("idempotency_key") != self.operation_id
                or not isinstance(intent, dict)
                or intent.get("event_type") != self.event_type
                or intent.get("payload_sha256") != self.payload_sha256
                or intent.get("operation_sha256") != self.receipt["operation_sha256"]
                or intent.get("state_writes") != []
                or intent.get("source_dependencies") != []):
            raise AuthorityError("The durable authority transition differs from the held event request.")
        if self._receipt_revoked():
            raise AuthorityError("The run transition receipt was revoked before successor verification.")
        current = store.read_head(self.stream)
        if (current is None or current.revision != event.revision
                or current.digest != event.event_sha256
                or current.parent_digest != event.parent_sha256):
            raise AuthorityError("The run head is not the exact committed successor.")
        # The enclosing map lease checks its token, plan head, and map head on
        # every later current() call and again when its context exits.
        self.task_map_lease.run_head = current
        self._successor = event.event_sha256
        if self.current() is not True:
            raise AuthorityError("The authenticated run successor is no longer current.")

    def _find_durable_transition(self):
        """Return the retained event only when the exact request already committed."""
        from .history import RuntimeHistory

        store = self.task_map_lease.owner.planning.authority._store
        rows = [row for row in store.bounded_authority_transitions(
            self.stream, max_rows=4096, max_bytes=64 * 1024 * 1024,
        ) if row["idempotency_key"] == self.operation_id]
        if not rows:
            return None
        if len(rows) != 1:
            raise AuthorityError("The run operation ID has conflicting retained authority transitions.")
        transition = rows[0]
        intent = transition.get("operation_intent")
        if (transition.get("stream") != self.stream
                or transition.get("receipt") != self.receipt
                or transition.get("target") != self.target.to_claim()
                or transition.get("idempotency_key") != self.operation_id
                or not isinstance(intent, dict)
                or intent.get("event_type") != self.event_type
                or intent.get("payload_sha256") != self.payload_sha256
                or intent.get("operation_sha256") != self.receipt["operation_sha256"]
                or intent.get("state_writes") != []
                or intent.get("source_dependencies") != []):
            raise AuthorityError("The retained run transition differs from the exact retry request.")
        traversal = RuntimeHistory(store, self.stream).traverse(
            target_sha256=transition["event_sha256"], max_records=4096,
            max_pages=256, max_bytes=64 * 1024 * 1024,
        )
        event = traversal.target
        if (event is None or event.event_sha256 != transition["event_sha256"]
                or event.revision != transition["event_revision"]
                or event.event_type != self.event_type or event.payload != self.payload
                or event.idempotency_key != self.operation_id
                or event.parent_sha256 != self.target.expected_state_head_sha256
                or self.target.expected_parent_revision + 1 != event.revision):
            raise AuthorityError("The retained run event does not match the exact retry request.")
        if self._receipt_revoked():
            raise AuthorityError("The retained run transition receipt is revoked.")
        return {"event_sha256": event.event_sha256, "revision": event.revision,
                "parent_sha256": event.parent_sha256}

