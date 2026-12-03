"""Compose the protected planning host and authenticated event IPC service."""

import os
import re
import hashlib
from typing import Mapping

from .cryptokit_signer import QualifiedCryptoKitEd25519Key
from .errors import AuthorityError, ValidationError
from .host_event_admission import LocalAuthorityHostEventRequestAdmission, LocalAuthorityHostHistoryAdmission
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
        return server
    except BaseException:
        service.close()
        raise
