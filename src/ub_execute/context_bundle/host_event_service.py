"""Compose the protected planning host and authenticated event IPC service."""

import os
import re
import hashlib
import signal
import threading
from typing import Mapping
from types import MappingProxyType

from .cryptokit_signer import QualifiedCryptoKitEd25519Key
from .errors import AuthorityError, ValidationError
from .host_event_admission import (LocalAuthorityHostEventRequestAdmission, LocalAuthorityHostHistoryAdmission,
                                   LocalRecipientBindingAdmission, LocalTaskMapHistoryAdmission)
from .host_event_store_ipc import HostEventStoreIPCServer
from .host_planning_runtime import HostPlanningRuntimeComposition
from .local_authority import UnixSocketPlanningFreezeProvider
from .run_workspace_host import ProtectedRunWorkspaceHost
from .workspace_writer_ipc import WorkspaceWriterIPCClient


_REQUIRED_SCOPES = {
    "host-event-ipc:context_event.commit", "host-event-ipc:context_history.binding",
    "host-event-ipc:context_history.read", "host-event-ipc:receipt.status",
}
_REQUIRED_ACTIONS = {"host_event_request.admit", "context_run_create", "context_task_claim",
                     "context_task_submit", "context_task_accept", "context_run_history_binding",
                     "context_run_history_read"}


def compose_host_event_server(planning, *, socket_path, socket_gid, client_keys,
                              principal_ids_by_uid, proof_signer, proof_verifier):
    """Create an unstarted event server using only protected host components."""
    if (not isinstance(planning, HostPlanningRuntimeComposition)
            or not isinstance(planning.run_host, ProtectedRunWorkspaceHost)
            or not isinstance(planning.run_host._writer_authority, WorkspaceWriterIPCClient)):
        raise AuthorityError("The event service needs protected planning and workspace writer hosts.")
    provider = planning.runtime.context_authority_provider
    if (not isinstance(provider, UnixSocketPlanningFreezeProvider)
            or planning.authority._host_verifier is not provider
            or provider.socket_owner_uid != os.geteuid() or provider.socket_gid is None
            or not isinstance(provider.principal_signer, QualifiedCryptoKitEd25519Key)
            or not isinstance(provider.verifier, QualifiedCryptoKitEd25519Key)
            or provider.principal_grant is None):
        raise AuthorityError("The event service needs a qualified host authority principal.")
    grant = provider.principal_grant
    if (grant.principal_uid != os.geteuid() or not _REQUIRED_ACTIONS.issubset(grant.allowed_actions)
            or not _REQUIRED_SCOPES.issubset(grant.allowed_scopes)):
        raise AuthorityError("The host principal lacks the exact event and history permissions.")
    if (not isinstance(proof_signer, QualifiedCryptoKitEd25519Key)
            or not isinstance(proof_verifier, QualifiedCryptoKitEd25519Key)
            or proof_signer.private_key_path is None or proof_verifier.private_key_path is not None
            or proof_signer.public_key != proof_verifier.public_key):
        raise AuthorityError("The event service needs one qualified proof key pair.")
    if (not isinstance(client_keys, Mapping) or not client_keys or not isinstance(principal_ids_by_uid, Mapping)
            or set(client_keys) != set(principal_ids_by_uid)
            or any(type(uid) is not int or uid <= 0 or uid == os.geteuid() for uid in client_keys)
            or any(not isinstance(value, str) or not re.fullmatch(r"local-key:[0-9a-f]{64}", value)
                   for value in principal_ids_by_uid.values())
            or len(set(principal_ids_by_uid.values())) != len(principal_ids_by_uid)
            or grant.principal_id in principal_ids_by_uid.values()):
        raise ValidationError("Event clients need distinct UIDs and authority principals outside the host.")
    proof_principal = "local-key:" + hashlib.sha256(
        bytes.fromhex("302a300506032b6570032100") + proof_signer.public_key).hexdigest()
    if proof_principal in principal_ids_by_uid.values():
        raise AuthorityError("The event proof key must differ from each client principal.")
    host_principal = grant.principal_id
    request_admission = LocalAuthorityHostEventRequestAdmission(
        {uid: provider for uid in client_keys}, dict(principal_ids_by_uid))
    history_admission = LocalAuthorityHostHistoryAdmission(provider, host_principal)
    service = planning.create_event_commit_service(signer=proof_signer, verifier=proof_verifier,
                                                    receipt_revoked=provider.receipt_revoked)
    try:
        server = HostEventStoreIPCServer(socket_path, service, client_keys, socket_gid=socket_gid,
                                         admit_request=request_admission, admit_history=history_admission)
        server._owns_service = True
        if "host-event-ipc:context_task_map.binding" in grant.allowed_scopes:
            server._task_map_admission = LocalTaskMapHistoryAdmission(planning, service)
        return server
    except BaseException:
        if "server" in locals():
            server.close()
        else:
            service.close()
        raise


class HostRecipientReadRegistry:
    """Retain immutable host-selected read requests for recipient bindings."""

    def __init__(self, *, max_entries=65536, prohibited_principal_id=None, allowed_read_scopes=None):
        if type(max_entries) is not int or not 1 <= max_entries <= 1000000:
            raise ValidationError("Recipient read registry needs a bounded capacity.")
        if prohibited_principal_id is not None and (not isinstance(prohibited_principal_id, str)
                or not re.fullmatch(r"local-key:[0-9a-f]{64}", prohibited_principal_id)):
            raise ValidationError("Recipient read registry needs an exact prohibited principal.")
        self._max_entries = max_entries
        self._prohibited_principal_id = prohibited_principal_id
        if allowed_read_scopes is not None and (not isinstance(allowed_read_scopes, dict)
                or set(allowed_read_scopes) != {"page", "source"}
                or any(not isinstance(value, frozenset) for value in allowed_read_scopes.values())):
            raise ValidationError("Recipient read registry needs exact host read scopes.")
        self._allowed_read_scopes = None if allowed_read_scopes is None else dict(allowed_read_scopes)
        self._entries = {}
        self._lock = threading.Lock()

    def register(self, identity, thread_id, kind, request):
        from .identity import canonical_json, json_value, sha256_bytes
        identity, request = json_value(identity), json_value(request)
        if (not isinstance(identity, dict) or not isinstance(request, dict)
                or not isinstance(thread_id, str) or not thread_id.strip() or len(thread_id) > 256
                or kind not in {"page", "source"}):
            raise ValidationError("Recipient registration needs an exact identity, thread, and read request.")
        if self._prohibited_principal_id is not None and identity.get("principal_id") == self._prohibited_principal_id:
            raise AuthorityError("The delivery signer cannot be the recipient principal.")
        if self._allowed_read_scopes is not None:
            target = request.get("target")
            if (not isinstance(target, dict) or target.get("action") != "context_" + kind + "_read"
                    or not isinstance(target.get("scope"), list) or len(target["scope"]) != 1
                    or not isinstance(target["scope"][0], str)
                    or target["scope"][0] not in self._allowed_read_scopes[kind]):
                raise AuthorityError("The host grant does not authorize this recipient read.")
        key = (sha256_bytes(canonical_json(identity)), thread_id)
        value = {"kind": kind, "request": request}
        with self._lock:
            prior = self._entries.get(key)
            if prior is not None:
                if prior != value:
                    raise AuthorityError("The recipient binding already names another read request.")
                return
            if len(self._entries) >= self._max_entries:
                raise AuthorityError("The recipient read registry is full.")
            self._entries[key] = value

    def resolve(self, identity, thread_id):
        from .identity import canonical_json, json_value, sha256_bytes
        identity = json_value(identity)
        if not isinstance(identity, dict) or not isinstance(thread_id, str):
            raise AuthorityError("The host recipient read is unavailable.")
        key = (sha256_bytes(canonical_json(identity)), thread_id)
        with self._lock:
            value = self._entries.get(key)
            if value is None:
                raise AuthorityError("The host recipient read is unavailable.")
            return json_value(value)


def compose_host_delivery_observer(planning, event_service, *, signer):
    """Compose host-only recipient authority before the runtime serves requests."""
    from .codex_recipient_authority import CodexRecipientAuthority
    from .delivery_witness import HostBoundDeliveryWitnessVerifier, SignedHostDeliveryWitnessVerifier
    from .local_observed_read import LocalObservedReadHost

    if not isinstance(planning, HostPlanningRuntimeComposition):
        raise AuthorityError("Delivery composition needs a protected planning host.")
    runtime = planning.runtime
    verifier = runtime.context_delivery_verifier
    signature_verifier = getattr(verifier, "signature_verifier", None)
    provider = runtime.context_authority_provider
    grant = getattr(provider, "principal_grant", None)
    read_scopes = {kind: frozenset(scope for scope in getattr(grant, "allowed_scopes", ())
                                  if re.fullmatch("context:" + kind + r":[0-9a-f]{64}", scope))
                   for kind in ("page", "source")}
    if (not isinstance(signer, QualifiedCryptoKitEd25519Key) or signer.private_key_path is None
            or not isinstance(verifier, SignedHostDeliveryWitnessVerifier)
            or isinstance(verifier, HostBoundDeliveryWitnessVerifier)
            or not isinstance(signature_verifier, QualifiedCryptoKitEd25519Key)
            or signature_verifier.private_key_path is not None
            or signer.public_key != signature_verifier.public_key
            or not isinstance(provider, UnixSocketPlanningFreezeProvider)
            or not isinstance(provider.principal_signer, QualifiedCryptoKitEd25519Key)
            or provider.socket_owner_uid != os.geteuid() or provider.socket_gid is None
            or grant is None or grant.principal_uid != os.geteuid()
            or hashlib.sha256(bytes.fromhex("302a300506032b6570032100") + signer.public_key).hexdigest() == grant.key_sha256
            or not (_REQUIRED_ACTIONS | {"context_observed_read_admit"}).issubset(grant.allowed_actions)
            or not _REQUIRED_SCOPES.issubset(grant.allowed_scopes)
            or not any(read_scopes[kind] and "context_" + kind + "_read" in grant.allowed_actions
                       for kind in ("page", "source"))
            or "host-event-ipc:context_recipient.binding" not in grant.allowed_scopes
            or runtime.context_recipient_authority is not None or runtime.context_observed_read_host is not None):
        raise AuthorityError("Delivery composition needs qualified keys and exact host permissions.")
    signer_id = "local-key:" + hashlib.sha256(bytes.fromhex("302a300506032b6570032100") + signer.public_key).hexdigest()
    allowed = {kind: read_scopes[kind] if "context_" + kind + "_read" in grant.allowed_actions else frozenset()
               for kind in ("page", "source")}
    registry = HostRecipientReadRegistry(prohibited_principal_id=signer_id, allowed_read_scopes=allowed)
    admission = LocalRecipientBindingAdmission(planning, event_service, resolve_authorized_read=registry.resolve)
    recipients = CodexRecipientAuthority(
        admission, signer, max_delivery_age_seconds=verifier.max_age_seconds, clock=verifier.clock,
    )
    read_host = LocalObservedReadHost(provider)
    bound_verifier = HostBoundDeliveryWitnessVerifier(signature_verifier, recipients,
        max_age_seconds=verifier.max_age_seconds, clock=verifier.clock)
    runtime.context_recipient_authority = recipients
    runtime.context_observed_read_host = read_host
    runtime.context_delivery_verifier = bound_verifier
    return recipients, registry


def prepare_host_recipient(runtime, registry, channel, thread_id, kind, request):
    """Bind a verified read to a host-selected channel before observed delivery.

    This is a host-only operation. The caller must separately qualify and
    isolate the channel launcher; this function does not establish isolation.
    """
    from .codex_host_channel import CodexHostChannel
    from .identity import json_value
    from .public_observer import (_abort_observation, _authority, _authorized_page, _authorized_source,
                                  _check_read_lease, _read_lease)
    from .public_planning import _closed

    authority = _authority(runtime)
    admission = getattr(authority, "_authority", None)
    if (not isinstance(registry, HostRecipientReadRegistry)
            or not isinstance(admission, LocalRecipientBindingAdmission)
            or admission.planning.runtime is not runtime
            or admission.resolve_authorized_read != registry.resolve
            or not isinstance(channel, CodexHostChannel)
            or not isinstance(thread_id, str) or not thread_id.strip()
            or channel.thread_is_current(thread_id) is not True):
        raise AuthorityError("Recipient preparation needs the composed host and a current channel.")
    request = json_value(request)
    if kind == "page":
        _closed(request, {"run_id", "page"})
        read = request["page"]
        _closed(read, {"stream", "task_id", "revision_sha256", "packet_sha256", "page_index",
                       "page_bytes", "target", "operation_id", "receipt"})
        authorize = _authorized_page
    elif kind == "source":
        _closed(request, {"run_id", "task_id", "packet_sha256", "page_bytes", "source"})
        read = request["source"]
        _closed(read, {"stream", "source_id", "revision_sha256", "target", "operation_id", "receipt"})
        authorize = _authorized_source
    else:
        raise ValidationError("Recipient preparation needs a page or source read.")
    if not isinstance(request["run_id"], str) or not request["run_id"].strip():
        raise ValidationError("Recipient preparation needs a run ID.")
    bound = None
    try:
        with _read_lease(runtime, kind, request) as lease:
            _check_read_lease(lease, kind, request)
            verifier, principal, identity, content = authorize(runtime, request, read, lease)
            _check_read_lease(lease, kind, request)
            registry.register(identity, thread_id, kind, read)
            if kind == "page":
                authority.bind(identity, content, channel, thread_id)
            else:
                authority.bind_source(identity, content, channel, thread_id)
            bound = identity
            _check_read_lease(lease, kind, request)
            if verifier._host_verifier.verify_receipt(read["receipt"]) != principal:
                raise AuthorityError("The recipient principal changed during preparation.")
            _check_read_lease(lease, kind, request)
        return {"identity": identity, "thread_id": thread_id}
    except BaseException:
        if bound is not None:
            _abort_observation(authority, bound)
        raise


def _configured_task_map_runs(value):
    """Parse the host-selected run, plan and approved implementation area."""
    from .task_map import _safe_relative_path

    if not isinstance(value, list) or not 1 <= len(value) <= 256:
        raise ValidationError("Task map runs need a bounded host-selected configuration.")
    result = {}
    for item in value:
        if (not isinstance(item, dict) or set(item) != {"run_id", "plan_stream", "implementation_area_paths"}
                or not isinstance(item["run_id"], str)
                or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", item["run_id"]) is None
                or item["run_id"] in result or not isinstance(item["plan_stream"], str)
                or not item["plan_stream"].strip() or len(item["plan_stream"]) > 256
                or any(ord(character) < 32 or ord(character) == 127 for character in item["plan_stream"])
                or not isinstance(item["implementation_area_paths"], list)
                or not 1 <= len(item["implementation_area_paths"]) <= 1024
                or any(not _safe_relative_path(path) for path in item["implementation_area_paths"])
                or len(set(item["implementation_area_paths"])) != len(item["implementation_area_paths"])):
            raise ValidationError("Each task map run needs an exact run, plan stream, and implementation area.")
        result[item["run_id"]] = (item["plan_stream"], tuple(sorted(item["implementation_area_paths"])))
    return MappingProxyType(result)


def compose_configured_host_event_server(config_path, config_sha256):
    """Load protected configuration and create the event service."""
    from .identity import parse_json_strict
    from .qualified_host_crypto import compose_qualified_host_crypto
    from .workspace_writer_service import _read_owner_file

    if not isinstance(config_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", config_sha256):
        raise ValidationError("Event service configuration needs an exact SHA-256.")
    raw = _read_owner_file(config_path, 256 * 1024, expected_sha256=config_sha256)
    config = parse_json_strict(raw)
    fields = {"version", "planning_state", "runtime_config_path", "runtime_config_sha256", "socket_path",
              "socket_gid", "clients", "proof_public_key_path", "proof_public_key_sha256",
              "proof_private_key_path", "cryptokit"}
    if (not isinstance(config, dict) or not fields.issubset(config)
            or set(config) - fields - {"delivery_observer", "task_map_runs"}
            or type(config["version"]) is not int or config["version"] != 1
            or not isinstance(config["clients"], list) or not 1 <= len(config["clients"]) <= 256):
        raise ValidationError("Event service configuration needs the exact version 1 fields.")
    observer_config = config.get("delivery_observer")
    task_map_runs = _configured_task_map_runs(config["task_map_runs"]) if "task_map_runs" in config else None
    if "delivery_observer" in config and (not isinstance(observer_config, dict)
            or set(observer_config) != {"public_key_path", "public_key_sha256", "private_key_path"}
            or any(not isinstance(observer_config[key], str) or not observer_config[key]
                   for key in observer_config)
            or not re.fullmatch(r"[0-9a-f]{64}", observer_config["public_key_sha256"])):
        raise ValidationError("Delivery observer configuration needs exact pinned key fields.")
    client_keys, principals = {}, {}
    for client in config["clients"]:
        if (not isinstance(client, dict) or set(client) != {"uid", "key_path", "key_sha256", "principal_id"}
                or type(client["uid"]) is not int or client["uid"] <= 0 or client["uid"] in client_keys
                or not isinstance(client["key_sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", client["key_sha256"])):
            raise ValidationError("Event clients need unique UIDs and pinned credentials.")
        client_keys[client["uid"]] = _read_owner_file(
            client["key_path"], 32, expected_sha256=client["key_sha256"], exact_size=32)
        principals[client["uid"]] = client["principal_id"]
    make_key, _qualification = compose_qualified_host_crypto(config["cryptokit"])
    proof_signer = make_key(config["proof_public_key_path"], config["proof_public_key_sha256"],
                            config["proof_private_key_path"])
    proof_verifier = make_key(config["proof_public_key_path"], config["proof_public_key_sha256"])
    challenge = b"spec-relay/host-event-proof-key-match/v1"
    if proof_verifier.verify(challenge, proof_signer.sign(challenge)) is not True:
        raise AuthorityError("The event proof private key does not match its public key.")
    observer_signer = None
    if observer_config is not None:
        observer_signer = make_key(observer_config["public_key_path"], observer_config["public_key_sha256"],
                                   observer_config["private_key_path"])
        observer_verifier = make_key(observer_config["public_key_path"], observer_config["public_key_sha256"])
        challenge = b"spec-relay/host-delivery-key-match/v1"
        if observer_verifier.verify(challenge, observer_signer.sign(challenge)) is not True:
            raise AuthorityError("The delivery private key does not match its public key.")
    planning = HostPlanningRuntimeComposition.compose_configured(
        config["planning_state"], config_path=config["runtime_config_path"],
        config_sha256=config["runtime_config_sha256"])
    server = compose_host_event_server(
        planning, socket_path=config["socket_path"], socket_gid=config["socket_gid"], client_keys=client_keys,
        principal_ids_by_uid=principals, proof_signer=proof_signer, proof_verifier=proof_verifier)
    try:
        if task_map_runs is not None:
            admission = getattr(server, "_task_map_admission", None)
            grant = getattr(getattr(admission, "provider", None), "principal_grant", None)
            if (not isinstance(admission, LocalTaskMapHistoryAdmission) or grant is None
                    or "context_task_map_amend" not in grant.allowed_actions):
                raise AuthorityError("Task map runs need host task-map admission permissions.")
            server._task_map_runs = task_map_runs
        if observer_signer is not None:
            server._delivery_recipients, server._delivery_read_registry = compose_host_delivery_observer(
                planning, server.service, signer=observer_signer)
    except BaseException:
        server.close()
        raise
    return server


def run_configured_host_event_server(config_path, config_sha256):
    """Run the event service until a termination signal arrives."""
    if threading.current_thread() is not threading.main_thread():
        raise ValidationError("The event service must start on the main thread.")
    server = compose_configured_host_event_server(config_path, config_sha256)
    stopped = threading.Event()
    handlers = {}
    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, lambda *_args: stopped.set())
        server.start()
        while not stopped.wait(0.2):
            if server._server_thread is None or not server._server_thread.is_alive():
                raise AuthorityError("The host event service stopped unexpectedly.")
    finally:
        server.close()
        for signum, handler in handlers.items():
            signal.signal(signum, handler)
    return 0
