"""Host-owned commits and durable proof for context-run event history.

This module is intended to run in the host service process. The application
must not have write access to ``store_path``. It uses the existing
``AuthorityVerifier.commit_transition`` transaction and signs proof only after
it re-reads the committed event and its authority transition from that store.
"""

from __future__ import annotations

import base64
from contextlib import closing
import json
import os
from pathlib import Path
import stat
import time
from typing import Any, Mapping

from .authority import AuthorityTarget, AuthorityVerifier, authority_operation_sha256
from .errors import AuthorityError, ValidationError
from .history import RuntimeHistory
from .identity import canonical_json, context_identity_sha256, json_value, sha256_bytes
from .protected_workspace import _libc, _require_no_acl
from .storage import BundleStore


_EVENT_ACTIONS = {
    "runtime_initialized": "context_run_create",
    "context_task_claimed": "context_task_claim",
    "context_task_submitted": "context_task_submit",
    "context_task_accepted": "context_task_accept",
}
_PROOF_SCHEMA = "host-context-event-commit-proof-v1"
_PROOF_TABLE = "host_context_event_commit_proofs"
_DEFAULT_MAX_EVENTS = 4096
_DEFAULT_MAX_HISTORY_BYTES = 64 * 1024 * 1024


class HostContextEventCommitService:
    """Commit context-run events and expose bounded authenticated history.

    ``authority_verifier`` and both key objects must be created by trusted host
    composition. ``receipt_revoked`` must query current host revocation state;
    the local BundleStore revocation ledger is checked as an additional fence.
    The service refuses a database or parent directory writable by other users.
    """

    def __init__(self, store_path, authority_verifier, *, signer, verifier,
                 receipt_revoked, admit_event, service_uid=None, max_events=_DEFAULT_MAX_EVENTS,
                 max_history_bytes=_DEFAULT_MAX_HISTORY_BYTES):
        if not isinstance(authority_verifier, AuthorityVerifier):
            raise AuthorityError("A composed host AuthorityVerifier is required.")
        if not callable(getattr(signer, "sign", None)) or not callable(getattr(verifier, "verify", None)):
            raise AuthorityError("Host signing and verification keys are required.")
        if not callable(receipt_revoked):
            raise AuthorityError("A trusted host receipt revocation lookup is required.")
        if not callable(admit_event):
            raise AuthorityError("A host-owned event-specific lifecycle admission is required.")
        if (type(max_events) is not int or max_events < 1
                or type(max_history_bytes) is not int or max_history_bytes < 1):
            raise ValidationError("Host history limits must be positive integers.")
        raw_path = Path(store_path).expanduser()
        if (not raw_path.is_absolute() or ".." in raw_path.parts
                or os.path.normpath(os.fspath(raw_path)) != os.fspath(raw_path)
                or len(raw_path.parts) < 3):
            raise AuthorityError("The host event store path must be normalized and absolute.")
        self.path = raw_path
        self.service_uid = os.geteuid() if service_uid is None else service_uid
        if type(self.service_uid) is not int or self.service_uid <= 0 or self.service_uid != os.geteuid():
            raise AuthorityError("The host event service must run as its configured non-root service UID.")
        self._path_components = tuple(self.path.parts[1:-1])
        self._filename = self.path.name
        self._directory_fds = []
        self._database_fd = None
        self._acl_library = _libc()
        self._pin_store_path()
        try:
            self._check_store_protection()
            self.store = BundleStore(self.path)
            self.authority_verifier = authority_verifier
            if authority_verifier._store.path != self.path:
                raise AuthorityError("The authority verifier must use this exact host-owned event store.")
            self.signer = signer
            self.verifier = verifier
            self.receipt_revoked = receipt_revoked
            self.admit_event = admit_event
            self.max_events = max_events
            self.max_history_bytes = max_history_bytes
            self._check_store_protection()
            self._install_proof_table()
        except BaseException:
            self._close_pinned_fds()
            raise

    def commit_context_event(self, receipt: Mapping[str, Any], target: AuthorityTarget, *,
                             operation_id: str, event_type: str, payload: Any,
                             state_writes=(), operation_receipts=()):
        """Commit one supported context-run event and return its host proof."""
        self._check_store_protection()
        self._validate_event_request(receipt, target, operation_id, event_type, payload,
                                     state_writes=state_writes,
                                     operation_receipts=operation_receipts)
        if target.expected_parent_revision + 1 > self.max_events:
            raise AuthorityError("The context run exceeds its host event limit.")
        # This adapter is installed by trusted host composition. MCP callers
        # cannot supply it or replace its current-lease check.
        with self.admit_event(
            event_type=event_type, receipt=receipt, target=target,
            payload=payload, operation_id=operation_id,
            operation_receipts=tuple(operation_receipts),
        ) as lifecycle_lease:
            current = getattr(lifecycle_lease, "current", None)
            preflight = getattr(lifecycle_lease, "precommit_check", None)
            validate_event = getattr(lifecycle_lease, "validate_event", None)
            if (not callable(current) or current() is not True
                    or not callable(preflight) or preflight() is not True
                    or not callable(validate_event)
                    or validate_event(receipt=receipt, target=target, event_type=event_type,
                                      payload=payload, operation_receipts=tuple(operation_receipts)) is not True):
                raise AuthorityError("The host event-specific lifecycle lease is not current.")
            if event_type == "runtime_initialized":
                validate_dependencies = getattr(lifecycle_lease, "validate_run_dependencies", None)
                if (not callable(validate_dependencies)
                        or validate_dependencies(tuple(operation_receipts)) is not True):
                    raise AuthorityError("The host cannot verify the exact frozen run dependency inventory.")

            def guarded_precommit():
                self._check_store_protection()
                return (current() is True and preflight() is True
                        and validate_event(receipt=receipt, target=target, event_type=event_type,
                                           payload=payload,
                                           operation_receipts=tuple(operation_receipts)) is True
                        and (event_type != "runtime_initialized"
                             or validate_dependencies(tuple(operation_receipts)) is True))

            result = self.authority_verifier.commit_transition(
                receipt, target, idempotency_key=operation_id, event_type=event_type,
                payload=payload, state_writes=state_writes,
                operation_receipts=operation_receipts, precommit_check=guarded_precommit,
            )
            finish = getattr(lifecycle_lease, "finish_successor", None)
            if callable(finish) and not result.replayed:
                finish(result.event)
            if current() is not True:
                raise AuthorityError("The host event-specific lifecycle lease changed during commit.")
        proof = self._proof_from_committed_transition(operation_id, receipt, target, result.event)
        self._persist_proof(operation_id, proof)
        return {"event": _event_mapping(result.event), "proof": proof,
                "replayed": result.replayed}

    def read_authenticated_history(self, run_id: str, receipt: Mapping[str, Any],
                                   target: AuthorityTarget, *, operation_id: str):
        """Return a bounded full run history after current exact read admission."""
        self._check_store_protection()
        stream = "context-run:" + _require_text(run_id, "run ID")
        if (target.action != "context_run_history_read" or target.workflow_stream != stream):
            raise AuthorityError("The history read target does not bind this context run.")
        history = self._history_snapshot(run_id, stream)
        encoded = canonical_json(history)
        if len(encoded) > self.max_history_bytes:
            raise AuthorityError("The authenticated history exceeds the host byte limit.")
        history_sha = sha256_bytes(encoded)
        accepted_scopes = {("context:run-history:" + history_sha,),
                           ("context:run-history-run:" + run_id,)}
        if (target.scope not in accepted_scopes
                or target.expected_parent_revision != history["head"]["revision"]
                or target.expected_state_head_sha256 != history["head"]["event_sha256"]):
            raise AuthorityError("The read receipt does not bind this exact current history.")
        request_binding = {"run_id": run_id, "history_sha256": history_sha,
                           "head": history["head"]}
        expected_operation_sha = authority_operation_sha256(
            target, "context_run_history_read", request_binding, (),
        )
        if receipt.get("operation_sha256") != expected_operation_sha:
            raise AuthorityError("The read receipt does not bind the exact authenticated history.")
        reader = self.authority_verifier.verify(receipt, target, idempotency_key=operation_id)
        return {**history, "reader": {"principal_id": reader.principal_id,
                                      "issuer": reader.issuer,
                                      "permission": reader.permission}}

    def history_read_binding(self, run_id: str):
        """Return the digest/head a caller must bind in a current read receipt."""
        self._check_store_protection()
        stream = "context-run:" + _require_text(run_id, "run ID")
        history = self._history_snapshot(run_id, stream)
        encoded = canonical_json(history)
        if len(encoded) > self.max_history_bytes:
            raise AuthorityError("The authenticated history exceeds the host byte limit.")
        digest = sha256_bytes(encoded)
        return {"run_id": run_id, "stream": stream, "history_sha256": digest,
                "head": history["head"]}

    def _history_snapshot(self, run_id, stream):
        live_head = self.store.read_head(stream)
        if live_head is None:
            raise AuthorityError("The context run has no verified genesis event.")
        traversal = RuntimeHistory(self.store, stream).traverse(
            target_revision=live_head.revision,
            max_records=self.max_events, max_pages=self.max_events,
            max_bytes=self.max_history_bytes,
        )
        events = tuple(traversal.events)
        if self.store.read_head(stream) != live_head:
            raise AuthorityError("The context run changed during authenticated history traversal.")
        if (not events or events[0].event_type != "runtime_initialized"
                or traversal.head is None):
            raise AuthorityError("The context run has no verified genesis event.")
        transitions = self.store.bounded_authority_transitions(
            stream, max_rows=self.max_events, max_bytes=self.max_history_bytes,
        )
        by_event = {item["event_sha256"]: item for item in transitions}
        if len(by_event) != len(events):
            raise AuthorityError("Every history event needs one stored authority transition.")
        proofs = []
        for event in events:
            transition = by_event.get(event.event_sha256)
            if transition is None or transition["event_revision"] != event.revision:
                raise AuthorityError("History differs from its stored authority transition.")
            if transition["idempotency_key"] != event.idempotency_key:
                raise AuthorityError("The event operation ID differs from its stored transition.")
            if self.store.authority_receipt_revoked(transition["receipt_id"]):
                raise AuthorityError("A context event was written under a revoked receipt.")
            try:
                revoked = self.receipt_revoked(transition["receipt_id"])
            except Exception as exc:
                raise AuthorityError("The host could not confirm historical receipt status.") from exc
            if type(revoked) is not bool or revoked:
                raise AuthorityError("A context event receipt is revoked or its status is unknown.")
            proof = self._load_proof(transition["idempotency_key"])
            self._verify_proof_against_event(proof, transition, event)
            proofs.append(proof)
        return {
            "run_id": run_id, "stream": stream,
            "head": {"revision": traversal.head.revision,
                     "event_sha256": traversal.head.digest},
            "events": [_event_mapping(item) for item in events],
            "proofs": proofs,
        }

    def verify_proof(self, proof):
        return verify_host_event_commit_proof(self.verifier, proof)

    def _validate_event_request(self, receipt, target, operation_id, event_type, payload,
                                *, state_writes=(), operation_receipts=()):
        if not isinstance(target, AuthorityTarget) or not isinstance(payload, Mapping):
            raise AuthorityError("A typed target and exact context event payload are required.")
        if event_type not in _EVENT_ACTIONS or target.action != _EVENT_ACTIONS[event_type]:
            raise AuthorityError("The context event type is not admitted by this host service.")
        if target.workflow_stream != "context-run:" + _require_text(payload.get("run_id"), "run ID"):
            raise AuthorityError("The event payload does not bind the exact context run stream.")
        if event_type != "runtime_initialized" and not _require_text(payload.get("task_id"), "task ID"):
            raise AuthorityError("A task event needs its exact task ID.")
        operation_sha = authority_operation_sha256(target, event_type, payload, state_writes)
        if (not isinstance(receipt, Mapping) or not _require_text(operation_id, "operation ID")
                or receipt.get("operation_id") != operation_id
                or receipt.get("target") != target.to_claim()
                or receipt.get("operation_sha256") != operation_sha):
            raise AuthorityError("The signed receipt does not bind this exact context event.")
        if event_type == "runtime_initialized":
            if not operation_receipts:
                raise AuthorityError("Run genesis needs its exact freeze and publication receipts.")
            dependency_actions = []
            for dependency in operation_receipts:
                if not isinstance(dependency, Mapping):
                    raise AuthorityError("Run genesis dependencies must be exact signed receipts.")
                action = dependency.get("action")
                nested_target = dependency.get("target")
                if action is None and isinstance(nested_target, Mapping):
                    action = nested_target.get("action")
                if (isinstance(nested_target, Mapping)
                        and nested_target.get("action") != action):
                    raise AuthorityError("A run dependency receipt has conflicting action claims.")
                if action not in {"planning_freeze", "source_approval",
                                  "context_frozen_bundle_publish"}:
                    raise AuthorityError("Run genesis has an unsupported or untyped dependency receipt.")
                if (not _require_text(dependency.get("receipt_id"), "dependency receipt ID")
                        or not _require_text(dependency.get("operation_id"), "dependency operation ID")):
                    raise AuthorityError("Run genesis dependency receipt identity is incomplete.")
                dependency_actions.append(action)
            required_action_values = [item for item in dependency_actions if item != "source_approval"]
            if ("planning_freeze" not in dependency_actions
                    or "context_frozen_bundle_publish" not in dependency_actions
                    or len(required_action_values) != len(set(required_action_values))):
                raise AuthorityError("Run genesis needs one exact freeze and publication receipt.")
            dependency_ids = [(item["operation_id"], item["receipt_id"])
                              for item in operation_receipts]
            if (len(dependency_ids) != len(set(dependency_ids))
                    or len({item[0] for item in dependency_ids}) != len(dependency_ids)
                    or len({item[1] for item in dependency_ids}) != len(dependency_ids)):
                raise AuthorityError("Run genesis dependency receipts must be unique.")

    def _proof_from_committed_transition(self, operation_id, receipt, target, returned_event):
        transition_rows = self.store.bounded_authority_transitions(
            target.workflow_stream, max_rows=self.max_events, max_bytes=self.max_history_bytes,
        )
        matching = [row for row in transition_rows if row["idempotency_key"] == operation_id]
        if len(matching) != 1:
            raise AuthorityError("The committed event has no unique stored authority transition.")
        transition = matching[0]
        live_head = self.store.read_head(target.workflow_stream)
        if live_head is None:
            raise AuthorityError("The committed event stream has no durable head.")
        traversal = RuntimeHistory(self.store, target.workflow_stream).traverse(
            target_revision=live_head.revision,
            max_records=self.max_events, max_pages=self.max_events,
            max_bytes=self.max_history_bytes,
        )
        matches = [event for event in traversal.events
                   if event.idempotency_key == operation_id]
        if self.store.read_head(target.workflow_stream) != live_head:
            raise AuthorityError("The event stream changed while its commit proof was being prepared.")
        if len(matches) != 1 or _event_identity(matches[0]) != _event_identity(returned_event):
            raise AuthorityError("The returned event differs from the durable verified event.")
        if (transition["receipt_id"] != receipt.get("receipt_id")
                or transition["receipt"] != json_value(receipt)
                or transition["target"] != target.to_claim()
                or transition["operation_intent"].get("operation_sha256")
                != receipt.get("operation_sha256")
                or transition["event_sha256"] != matches[0].event_sha256
                or transition["event_revision"] != matches[0].revision):
            raise AuthorityError("The stored transition differs from the exact committed operation.")
        proof = _make_proof(self.signer, transition, matches[0])
        verify_host_event_commit_proof(self.verifier, proof)
        return proof

    def _install_proof_table(self):
        with closing(self.store._connect()) as db:
            db.execute(f"CREATE TABLE IF NOT EXISTS {_PROOF_TABLE} ("
                       "operation_id TEXT PRIMARY KEY, proof_json TEXT NOT NULL, created_at REAL NOT NULL)")
            db.execute(f"CREATE TRIGGER IF NOT EXISTS {_PROOF_TABLE}_no_update BEFORE UPDATE ON {_PROOF_TABLE} "
                       "BEGIN SELECT RAISE(ABORT, 'host event proofs are append-only'); END")
            db.execute(f"CREATE TRIGGER IF NOT EXISTS {_PROOF_TABLE}_no_delete BEFORE DELETE ON {_PROOF_TABLE} "
                       "BEGIN SELECT RAISE(ABORT, 'host event proofs are append-only'); END")

    def _persist_proof(self, operation_id, proof):
        self._check_store_protection()
        with closing(self.store._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(f"SELECT proof_json FROM {_PROOF_TABLE} WHERE operation_id=?",
                             (operation_id,)).fetchone()
            encoded = canonical_json(proof).decode("utf-8")
            if row is None:
                db.execute(f"INSERT INTO {_PROOF_TABLE} VALUES (?,?,?)",
                           (operation_id, encoded, time.time()))
            elif row[0] != encoded:
                prior = json.loads(row[0])
                if not self.verify_proof(prior) or _proof_body(prior) != _proof_body(proof):
                    raise AuthorityError("The operation already has a different stored commit proof.")
                proof = prior
            db.commit()
        self._check_store_protection()

    def _load_proof(self, operation_id):
        self._check_store_protection()
        with closing(self.store._connect()) as db:
            row = db.execute(f"SELECT proof_json FROM {_PROOF_TABLE} WHERE operation_id=?",
                             (operation_id,)).fetchone()
        if row is None:
            raise AuthorityError("The host has no durable proof for this context event.")
        proof = json.loads(row[0])
        if not self.verify_proof(proof):
            raise AuthorityError("The durable host event proof signature is invalid.")
        return proof

    def _verify_proof_against_event(self, proof, transition, event):
        verify_host_event_commit_proof(self.verifier, proof)
        expected = _make_proof_body(transition, event)
        if _proof_body(proof) != expected:
            raise AuthorityError("The host event proof differs from the stored event transition.")

    def _pin_store_path(self):
        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            root_fd = os.open("/", directory_flags)
            self._directory_fds.append(root_fd)
            current_fd = root_fd
            for index, component in enumerate(self._path_components):
                next_fd = os.open(component, directory_flags, dir_fd=current_fd)
                self._directory_fds.append(next_fd)
                current_fd = next_fd
                self._check_directory_fd(next_fd, is_store_parent=(index == len(self._path_components) - 1))
            self._database_fd = os.open(
                self._filename, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=current_fd,
            )
            self._check_database_fd(self._database_fd)
        except AuthorityError:
            self._close_pinned_fds()
            raise
        except OSError as exc:
            self._close_pinned_fds()
            raise AuthorityError("The host event store path could not be pinned without following links.") from exc

    def _check_store_protection(self):
        if not self._directory_fds or self._database_fd is None:
            raise AuthorityError("The host event store is not pinned.")
        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        current_fd = self._directory_fds[0]
        self._check_directory_fd(current_fd, is_store_parent=False, is_root=True)
        for index, component in enumerate(self._path_components):
            try:
                candidate_fd = os.open(component, directory_flags, dir_fd=current_fd)
            except OSError as exc:
                raise AuthorityError("A pinned host event store ancestor changed or became a link.") from exc
            try:
                if _inode_identity(os.fstat(candidate_fd)) != _inode_identity(os.fstat(self._directory_fds[index + 1])):
                    raise AuthorityError("A pinned host event store ancestor changed identity.")
                self._check_directory_fd(candidate_fd, is_store_parent=(index == len(self._path_components) - 1))
            finally:
                os.close(candidate_fd)
            current_fd = self._directory_fds[index + 1]
        try:
            info = os.stat(self._filename, dir_fd=current_fd, follow_symlinks=False)
        except OSError as exc:
            raise AuthorityError("The pinned host event database disappeared.") from exc
        if (_inode_identity(info) != _inode_identity(os.fstat(self._database_fd))
                or stat.S_ISLNK(info.st_mode)):
            raise AuthorityError("The host event database path changed identity.")
        self._check_database_fd(self._database_fd)
        self._check_sidecars(current_fd)

    def _check_directory_fd(self, fd, *, is_store_parent, is_root=False):
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise AuthorityError("The host event store path contains a non-directory ancestor.")
        if is_root:
            allowed_owner = {0, self.service_uid}
        else:
            allowed_owner = {0, self.service_uid}
        if info.st_uid not in allowed_owner:
            raise AuthorityError("A host event store ancestor has an untrusted owner.")
        if is_store_parent:
            if info.st_uid != self.service_uid or info.st_mode & 0o077:
                raise AuthorityError("The host event store parent must be service-owned and private.")
        elif info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            raise AuthorityError("A writable host event store ancestor must be sticky.")
        try:
            _require_no_acl(self._acl_library, fd)
        except Exception as exc:
            raise AuthorityError("The host could not prove that an event store ancestor has no ACL.") from exc

    def _check_database_fd(self, fd):
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.service_uid
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise AuthorityError("The host event database must be a private, single-link service file.")
        try:
            _require_no_acl(self._acl_library, fd)
        except Exception as exc:
            raise AuthorityError("The host could not prove that the event database has no ACL.") from exc

    def _check_sidecars(self, directory_fd):
        for suffix in ("-wal", "-shm", "-journal"):
            name = self._filename + suffix
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise AuthorityError("A SQLite sidecar could not be inspected without following links.") from exc
            if stat.S_ISLNK(info.st_mode):
                raise AuthorityError("SQLite sidecars cannot be symbolic links, including dangling links.")
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory_fd)
            except OSError as exc:
                raise AuthorityError("A SQLite sidecar could not be pinned without following links.") from exc
            try:
                opened = os.fstat(fd)
                if (_inode_identity(info) != _inode_identity(opened)
                        or not stat.S_ISREG(opened.st_mode)
                        or opened.st_uid != self.service_uid or opened.st_mode & 0o077):
                    raise AuthorityError("A SQLite sidecar is not a private service-owned file.")
                try:
                    _require_no_acl(self._acl_library, fd)
                except Exception as exc:
                    raise AuthorityError("The host could not prove that a SQLite sidecar has no ACL.") from exc
            finally:
                os.close(fd)

    def _close_pinned_fds(self):
        for fd in reversed(self._directory_fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self._directory_fds = []
        if self._database_fd is not None:
            try:
                os.close(self._database_fd)
            except OSError:
                pass
            self._database_fd = None

    def close(self):
        self._close_pinned_fds()


def verify_host_event_commit_proof(verifier, proof):
    """Verify proof signature and every content-derived binding."""
    required = {
        "version", "schema", "operation_id", "receipt_id", "operation_sha256",
        "target_sha256", "transition_sha256", "request_digest", "principal_id", "issuer",
        "stream", "revision", "event_type", "payload", "payload_sha256",
        "parent_sha256", "event_sha256", "receipt", "target", "operation_intent", "signature",
    }
    if (not isinstance(proof, Mapping) or set(proof) != required
            or proof.get("version") != 1 or proof.get("schema") != _PROOF_SCHEMA):
        raise AuthorityError("The host event proof has an invalid closed schema.")
    body = _proof_body(proof)
    try:
        signature = base64.b64decode(proof["signature"], validate=True)
        if verifier.verify(canonical_json(body), signature) is not True:
            raise AuthorityError("The host event proof signature is invalid.")
    except AuthorityError:
        raise
    except Exception as exc:
        raise AuthorityError("The host event proof signature is invalid.") from exc
    if (not _is_sha(proof["operation_sha256"]) or not _is_sha(proof["target_sha256"])
            or not _is_sha(proof["transition_sha256"]) or not _is_sha(proof["request_digest"])
            or not _is_sha(proof["payload_sha256"])
            or not _is_sha(proof["event_sha256"]) or type(proof["revision"]) is not int
            or proof["revision"] < 1):
        raise AuthorityError("The host event proof identity fields are invalid.")
    if proof["parent_sha256"] is not None and not _is_sha(proof["parent_sha256"]):
        raise AuthorityError("The host event proof parent digest is invalid.")
    event_body = {"stream": proof["stream"], "revision": proof["revision"],
                  "event_type": proof["event_type"], "payload": proof["payload"],
                  "parent_sha256": proof["parent_sha256"]}
    if (sha256_bytes(canonical_json(proof["payload"])) != proof["payload_sha256"]
            or context_identity_sha256("event", event_body) != proof["event_sha256"]):
        raise AuthorityError("The host event proof does not match its exact event preimage.")
    target = proof.get("target")
    intent = proof.get("operation_intent")
    if not isinstance(target, Mapping) or not isinstance(intent, Mapping):
        raise AuthorityError("The host event proof omits its stored authority binding.")
    if (context_identity_sha256("authority_target", target) != proof["target_sha256"]
            or intent.get("event_type") != proof["event_type"]
            or intent.get("payload_sha256") != proof["payload_sha256"]
            or intent.get("operation_sha256") != proof["operation_sha256"]
            or context_identity_sha256("authority_operation", {
                "target": target, "event_type": proof["event_type"],
                "payload": proof["payload"], "state_writes": intent.get("state_writes"),
            }) != proof["operation_sha256"]):
        raise AuthorityError("The host event proof does not match its signed authority intent.")
    receipt = proof["receipt"]
    is_map = proof["event_type"] == "task_map_amended"
    expected_action = "context_task_map_amend" if is_map else _EVENT_ACTIONS.get(proof["event_type"])
    if is_map:
        import re
        prefix = "context-task-map:"
        run_id = proof["stream"].removeprefix(prefix)
        valid_stream = (proof["stream"].startswith(prefix)
                        and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", run_id) is not None
                        and isinstance(proof["payload"], Mapping)
                        and proof["payload"].get("schema") == "task-map-amendment-v1")
    else:
        valid_stream = (isinstance(proof["payload"], Mapping)
                        and proof["payload"].get("run_id") == proof["stream"].removeprefix("context-run:"))
    if (not isinstance(receipt, Mapping)
            or receipt.get("receipt_id") != proof["receipt_id"]
            or receipt.get("operation_id") != proof["operation_id"]
            or receipt.get("operation_sha256") != proof["operation_sha256"]
            or receipt.get("target") != target
            or target.get("workflow_stream") != proof["stream"]
            or target.get("action") != expected_action or not valid_stream):
        raise AuthorityError("The host event proof receipt or target binding is invalid.")
    transition = _transition_body_from_proof(proof)
    if sha256_bytes(canonical_json(transition)) != proof["transition_sha256"]:
        raise AuthorityError("The host event proof transition digest is invalid.")
    return True


def _make_proof(signer, transition, event):
    body = _make_proof_body(transition, event)
    signature = base64.b64encode(signer.sign(canonical_json(body))).decode("ascii")
    return {**body, "signature": signature}


def _make_proof_body(transition, event):
    target = transition["target"]
    receipt = transition["receipt"]
    intent = transition["operation_intent"]
    payload = json_value(event.payload)
    transition_value = {
        "operation_id": transition["idempotency_key"], "stream": transition["stream"],
        "request_digest": transition["request_digest"], "receipt_id": transition["receipt_id"],
        "principal_id": transition["principal_id"], "issuer": transition["issuer"],
        "event_revision": transition["event_revision"], "event_sha256": transition["event_sha256"],
        "receipt": receipt, "target": target, "operation_intent": intent,
    }
    op_sha = receipt.get("operation_sha256")
    return {
        "version": 1, "schema": _PROOF_SCHEMA,
        "operation_id": transition["idempotency_key"], "receipt_id": transition["receipt_id"],
        "request_digest": transition["request_digest"],
        "operation_sha256": op_sha,
        "target_sha256": context_identity_sha256("authority_target", target),
        "transition_sha256": sha256_bytes(canonical_json(transition_value)),
        "principal_id": transition["principal_id"], "issuer": transition["issuer"],
        "stream": event.stream, "revision": event.revision, "event_type": event.event_type,
        "payload": payload, "payload_sha256": sha256_bytes(canonical_json(payload)),
        "parent_sha256": event.parent_sha256, "event_sha256": event.event_sha256,
        "receipt": receipt, "target": target, "operation_intent": intent,
    }


def _transition_body_from_proof(proof):
    return {
        "operation_id": proof["operation_id"], "stream": proof["stream"],
        "request_digest": proof["request_digest"],
        "receipt_id": proof["receipt_id"], "principal_id": proof["principal_id"],
        "issuer": proof["issuer"], "event_revision": proof["revision"],
        "event_sha256": proof["event_sha256"], "target": proof["target"],
        "receipt": proof["receipt"], "operation_intent": proof["operation_intent"],
    }


def _proof_body(proof):
    return {key: value for key, value in proof.items() if key != "signature"}


def _event_mapping(event):
    return {"stream": event.stream, "revision": event.revision,
            "event_type": event.event_type, "payload": json_value(event.payload),
            "idempotency_key": event.idempotency_key, "created_at": event.created_at,
            "event_sha256": event.event_sha256, "parent_sha256": event.parent_sha256}


def _event_identity(event):
    return {key: value for key, value in _event_mapping(event).items()
            if key != "created_at"}


def _require_text(value, label):
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"A non-empty {label} is required.")
    return value


def _is_sha(value):
    return (isinstance(value, str) and len(value) == 64
            and all(char in "0123456789abcdef" for char in value))


def _inode_identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
            stat.S_IMODE(info.st_mode), info.st_nlink)
