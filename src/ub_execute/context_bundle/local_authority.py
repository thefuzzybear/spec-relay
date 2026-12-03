"""Private Unix-socket authority service for exact Spec Relay operations.

This module supplies a repository-side service and client adapter. It does not
claim that a local UID proves human presence or protects against another process
with the same UID. Production use requires an admitted signer, an independently
approved delegation bootstrap, and the host process composition described in
the design. The module installs no service and reads no Keychain data.
"""

from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
from contextvars import ContextVar
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
import stat
import struct
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Any, Mapping, Protocol

from .authority import (
    CurrentAdmission, PreparedPlanningFreezeApproval, PlanningFreezeLease,
    PlanningFreezeOutcome, RecoveredPlanningFreezeLease, VerifiedPrincipal,
)
from .errors import AuthorityError, ValidationError
from .identity import CanonicalRecord, canonical_json, context_identity_sha256, json_value, sha256_bytes


_MAX_FRAME = 2 * 1024 * 1024
_OBSERVED_GLOBAL_LIMIT = 64
_OBSERVED_HOST_LIMIT = 8
_OBSERVED_RECEIPT_LIMIT = 1
_HOST_EVENT_REQUEST_LIMIT = 100000
_HOST_EVENT_REQUEST_GENERATION_LIMIT = 128
_HOST_EVENT_REQUEST_PERMISSION = "host_event_request.admit"
_HOST_EVENT_REQUEST_RPC = "host_event_request.acquire"
_PROTOCOL_VERSION = 1
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class SignatureProvider(Protocol):
    def sign(self, message: bytes) -> bytes: ...
    def verify(self, message: bytes, signature: bytes) -> bool: ...


class _ClosingSQLiteConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


class _KeyPeer(int):
    def __new__(cls, uid, grant):
        value = super().__new__(cls, uid)
        value.grant = grant
        return value


def _principal_id(peer_uid):
    return peer_uid.grant.principal_id if isinstance(peer_uid, _KeyPeer) else f"local-uid:{peer_uid}"


def profile_artifact_access_sha256(request):
    """Identify exact bounded artifact access, independent of its operation ID."""
    from .storage import ProfileArtifactAccessRequestV1
    if not isinstance(request, ProfileArtifactAccessRequestV1):
        raise AuthorityError("The local artifact capability needs an exact access request.")
    ref = request.artifact_reference
    domain = b"spec-relay/profile-artifact-read/v1\0" if request.action == "read" else b"spec-relay/profile-artifact-write/v1\0"
    return sha256_bytes(domain + canonical_json({
        "action": request.action, "artifact": {"digest": ref.digest, "media_type": ref.media_type,
        "byte_length": ref.byte_length}, "budget_id": request.budget_id,
        "byte_ceiling": request.byte_ceiling, "profile_scope": request.profile_scope, "scope": request.scope,
    }))


class OpenSSLEd25519Key:
    """Ed25519 signing through the installed OpenSSL command.

    The service must receive a private key from trusted host composition. This
    class does not generate or install keys. A private key file owned by the same
    UID is not protected from hostile same-UID processes.
    """

    def __init__(self, *, public_key_path: str | Path,
                 private_key_path: str | Path | None = None,
                 openssl: str = "/opt/homebrew/bin/openssl"):
        self.public_key_path = Path(public_key_path).resolve(strict=True)
        self.private_key_path = (Path(private_key_path).resolve(strict=True)
                                 if private_key_path is not None else None)
        self.openssl = openssl
        if self.private_key_path is not None:
            details = self.private_key_path.stat()
            if (details.st_uid != os.geteuid()
                    or stat.S_IMODE(details.st_mode) & 0o077):
                raise AuthorityError("The authority signing key must be owner-only and owned by the service UID.")

    def sign(self, message: bytes) -> bytes:
        if self.private_key_path is None:
            raise AuthorityError("No host signing key is configured.")
        with tempfile.TemporaryDirectory(prefix="ub-authority-sign-") as directory:
            os.chmod(directory, 0o700)
            input_path = Path(directory) / "message.bin"
            input_path.write_bytes(message)
            os.chmod(input_path, 0o600)
            result = subprocess.run(
                [self.openssl, "pkeyutl", "-sign", "-rawin", "-inkey",
                 str(self.private_key_path), "-in", str(input_path)],
                capture_output=True, check=False,
            )
            if result.returncode:
                raise AuthorityError("The configured host signer rejected the signing request.")
            return result.stdout

    def verify(self, message: bytes, signature: bytes) -> bool:
        with tempfile.TemporaryDirectory(prefix="ub-authority-verify-") as directory:
            os.chmod(directory, 0o700)
            input_path = Path(directory) / "message.bin"
            signature_path = Path(directory) / "signature.bin"
            input_path.write_bytes(message)
            signature_path.write_bytes(signature)
            os.chmod(input_path, 0o600)
            os.chmod(signature_path, 0o600)
            result = subprocess.run(
                [self.openssl, "pkeyutl", "-verify", "-pubin", "-inkey",
                 str(self.public_key_path), "-rawin", "-in", str(input_path),
                 "-sigfile", str(signature_path)],
                capture_output=True, check=False,
            )
            return result.returncode == 0


class _PinnedPrincipalVerifier:
    """Keep the admitted public key bytes instead of reopening the provisioned path."""

    def __init__(self, grant, verifier):
        from .principal import principal_public_key_sha256
        with verifier.public_key_path.open("rb") as stream:
            self.key = stream.read(4097)
        if len(self.key) > 4096:
            raise AuthorityError("The principal public key exceeds its size limit.")
        self.openssl = getattr(verifier, "openssl", None)
        self._qualified_verifier = verifier if self.openssl is None else None
        if (self._qualified_verifier is not None
                and hashlib.sha256(bytes.fromhex("302a300506032b6570032100") + verifier.public_key).hexdigest()
                != grant.key_sha256):
            raise AuthorityError("The principal verifier does not match its pinned grant.")
        with tempfile.TemporaryDirectory(prefix="ub-principal-pin-") as directory:
            os.chmod(directory, 0o700)
            path = Path(directory) / "public.pem"
            path.write_bytes(self.key)
            os.chmod(path, 0o600)
            if principal_public_key_sha256(path) != grant.key_sha256:
                raise AuthorityError("The admitted principal public key changed during provisioning.")

    def verify(self, message, signature):
        if self._qualified_verifier is not None:
            return self._qualified_verifier.verify(message, signature)
        with tempfile.TemporaryDirectory(prefix="ub-principal-key-") as directory:
            os.chmod(directory, 0o700)
            path = Path(directory) / "public.pem"
            path.write_bytes(self.key)
            os.chmod(path, 0o600)
            return OpenSSLEd25519Key(public_key_path=path, openssl=self.openssl).verify(message, signature)


@dataclass(frozen=True)
class DelegationPolicyV1:
    """Immutable host policy with an external bootstrap signature."""

    principal_uid: int
    issuer: str
    delegation_id: str
    delegation_version: int
    allowed_actions: tuple[str, ...]
    allowed_scopes: tuple[str, ...]
    expires_at: float
    policy_sha256: str
    bootstrap_signature: str

    def __post_init__(self):
        if (type(self.principal_uid) is not int or self.principal_uid < 0
                or not self.issuer.strip() or not self.delegation_id.strip()
                or type(self.delegation_version) is not int or self.delegation_version < 1
                or not self.allowed_actions or tuple(sorted(set(self.allowed_actions))) != self.allowed_actions
                or not self.allowed_scopes or tuple(sorted(set(self.allowed_scopes))) != self.allowed_scopes
                or any(not item.strip() for item in (*self.allowed_actions, *self.allowed_scopes))
                or not math.isfinite(self.expires_at) or self.expires_at <= 0
                or not _is_sha(self.policy_sha256) or not self.bootstrap_signature):
            raise ValidationError("Delegation bootstrap policy is invalid or incomplete.")
        if self.policy_sha256 != self.computed_sha256:
            raise ValidationError("Delegation policy digest does not match its exact claims.")

    def claims(self):
        return {
            "version": 1, "principal_uid": self.principal_uid,
            "issuer": self.issuer, "delegation_id": self.delegation_id,
            "delegation_version": self.delegation_version,
            "allowed_actions": list(self.allowed_actions),
            "allowed_scopes": list(self.allowed_scopes), "expires_at": self.expires_at,
        }

    @property
    def computed_sha256(self):
        return sha256_bytes(b"spec-relay-delegation-policy-v1\0" + canonical_json(self.claims()))

    @classmethod
    def approved(cls, *, principal_uid: int, issuer: str, delegation_id: str,
                 delegation_version: int, allowed_actions: tuple[str, ...],
                 allowed_scopes: tuple[str, ...], expires_at: float,
                 bootstrap_signer: SignatureProvider) -> "DelegationPolicyV1":
        """Create a policy proof from an independently held bootstrap signer."""
        values = {
            "version": 1, "principal_uid": principal_uid, "issuer": issuer,
            "delegation_id": delegation_id, "delegation_version": delegation_version,
            "allowed_actions": list(sorted(set(allowed_actions))),
            "allowed_scopes": list(sorted(set(allowed_scopes))), "expires_at": expires_at,
        }
        digest = sha256_bytes(b"spec-relay-delegation-policy-v1\0" + canonical_json(values))
        signature = base64.b64encode(bootstrap_signer.sign(canonical_json({**values, "policy_sha256": digest}))).decode("ascii")
        return cls(principal_uid, issuer, delegation_id, delegation_version,
                   tuple(values["allowed_actions"]), tuple(values["allowed_scopes"]),
                   expires_at, digest, signature)


class UnixAuthorityService:
    """Embedded host service. The caller owns process lifetime and socket path."""

    def __init__(self, socket_path: str | Path, database_path: str | Path, *,
                 signer: SignatureProvider | None,
                 bootstrap_verifier: SignatureProvider | None,
                 bootstrap_policy: DelegationPolicyV1 | None,
                 principal_grants=(),
                 cross_uid_socket_gid: int | None = None,
                 freeze_lease_ttl_seconds: float = 31536000.0):
        if signer is None or bootstrap_verifier is None or bootstrap_policy is None:
            raise AuthorityError("Host signer and externally verified delegation bootstrap are required.")
        if (type(freeze_lease_ttl_seconds) not in {int, float}
                or not math.isfinite(freeze_lease_ttl_seconds)
                or freeze_lease_ttl_seconds <= 0):
            raise AuthorityError("Planning freeze lease duration must be finite and positive.")
        if cross_uid_socket_gid is not None:
            from .cryptokit_signer import QualifiedCryptoKitEd25519Key
            if (type(cross_uid_socket_gid) is not int or cross_uid_socket_gid < 0 or not principal_grants
                    or os.geteuid() == 0 or not isinstance(signer, QualifiedCryptoKitEd25519Key)
                    or not isinstance(bootstrap_verifier, QualifiedCryptoKitEd25519Key)
                    or bootstrap_verifier.private_key_path is not None
                    or signer.public_key == bootstrap_verifier.public_key):
                raise AuthorityError("Cross-user authority needs qualified host-only signers and key principals.")
        raw_socket = Path(socket_path)
        if (cross_uid_socket_gid is not None and (not raw_socket.is_absolute() or ".." in raw_socket.parts
                                                  or raw_socket.resolve() != raw_socket)):
            raise AuthorityError("Cross-user authority needs a normalized socket path without links.")
        self.cross_uid_socket_gid = cross_uid_socket_gid
        self.socket_path = raw_socket.resolve()
        raw_database = Path(database_path)
        if (cross_uid_socket_gid is not None and (not raw_database.is_absolute() or ".." in raw_database.parts
                                                  or raw_database.resolve() != raw_database)):
            raise AuthorityError("Cross-user authority needs a normalized database path without links.")
        self.database_path = raw_database.resolve()
        self.signer = signer
        self.bootstrap_verifier = bootstrap_verifier
        self.policy = bootstrap_policy
        self.freeze_lease_ttl_seconds = freeze_lease_ttl_seconds
        claims = {**bootstrap_policy.claims(), "policy_sha256": bootstrap_policy.policy_sha256}
        try:
            signature = base64.b64decode(bootstrap_policy.bootstrap_signature, validate=True)
        except Exception as exc:
            raise AuthorityError("The delegation bootstrap signature is invalid.") from exc
        if not bootstrap_verifier.verify(canonical_json(claims), signature):
            raise AuthorityError("The delegation bootstrap signature is not trusted.")
        from .principal import PrincipalKeyGrantV1
        if not isinstance(principal_grants, (list, tuple)) or len(principal_grants) > 256:
            raise AuthorityError("Principal grants must use a bounded collection.")
        self.principal_grants = {}
        for pair in principal_grants:
            verifier_type = OpenSSLEd25519Key if cross_uid_socket_gid is None else QualifiedCryptoKitEd25519Key
            if (not isinstance(pair, (tuple, list)) or len(pair) != 2 or not isinstance(pair[0], PrincipalKeyGrantV1)
                    or not isinstance(pair[1], verifier_type) or pair[1].private_key_path is not None):
                raise AuthorityError("Each principal needs a signed grant and public-key verifier.")
            grant, verifier = pair
            if (cross_uid_socket_gid is not None and grant.principal_uid != os.geteuid()
                    and {"host_event_request.admit", "host_event_request.acquire", "context_observed_read_admit"}
                    .intersection(grant.allowed_actions)):
                raise AuthorityError("A client principal cannot receive host-only authority actions.")
            grant.verify(verifier.public_key_path, bootstrap_verifier, bootstrap_policy,
                         allow_cross_uid=cross_uid_socket_gid is not None)
            if grant.key_sha256 in self.principal_grants:
                raise AuthorityError("Principal public keys must be unique.")
            self.principal_grants[grant.key_sha256] = (grant, _PinnedPrincipalVerifier(grant, verifier))
        self._server = None
        self._thread = None
        self._cross_db_parent_identity = None
        self._cross_db_identity = None
        self._initialize_ledger()

    def _connect(self):
        self.database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        parent_stat = self.database_path.parent.stat()
        if parent_stat.st_uid != os.geteuid() or stat.S_IMODE(parent_stat.st_mode) & 0o077:
            raise AuthorityError("Authority database directory must be service-owned and owner-only.")
        if self.database_path.exists():
            file_stat = self.database_path.stat()
            if (not stat.S_ISREG(file_stat.st_mode) or file_stat.st_uid != os.geteuid()
                    or stat.S_IMODE(file_stat.st_mode) & 0o077):
                raise AuthorityError("Authority database must be a service-owned owner-only regular file.")
        else:
            descriptor = os.open(self.database_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(descriptor)
        if self.cross_uid_socket_gid is not None:
            from .host_planning_runtime import _check_private_directory, _check_private_file
            self._cross_db_parent_identity = _check_private_directory(
                self.database_path.parent, self._cross_db_parent_identity)
            self._cross_db_identity = _check_private_file(self.database_path, self._cross_db_identity)
        db = sqlite3.connect(self.database_path, timeout=30, isolation_level=None,
                             factory=_ClosingSQLiteConnection)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def _initialize_ledger(self):
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS local_authority_policy (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), policy_json TEXT NOT NULL,
                    policy_sha256 TEXT NOT NULL, active INTEGER NOT NULL CHECK(active IN (0,1)),
                    revoked_at REAL, revoked_by_uid INTEGER
                );
                CREATE TABLE IF NOT EXISTS local_authority_receipts (
                    receipt_id TEXT PRIMARY KEY, receipt_json TEXT NOT NULL,
                    operation_id TEXT NOT NULL, operation_sha256 TEXT NOT NULL,
                    target_sha256 TEXT NOT NULL, revoked_at REAL
                );
                CREATE TABLE IF NOT EXISTS local_authority_prepared (
                    operation_id TEXT PRIMARY KEY, request_sha256 TEXT NOT NULL,
                    approval_json TEXT NOT NULL, created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS local_authority_freezes (
                    operation_id TEXT PRIMARY KEY, request_sha256 TEXT NOT NULL,
                    operation_sha256 TEXT NOT NULL, receipt_id TEXT NOT NULL,
                    dependency_set_sha256 TEXT NOT NULL, dependencies_json TEXT NOT NULL,
                    lease_json TEXT NOT NULL, status TEXT NOT NULL,
                    event_sha256 TEXT, outcome_sha256 TEXT, updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS local_authority_operations (
                    operation_id TEXT PRIMARY KEY, receipt_id TEXT NOT NULL,
                    operation_sha256 TEXT NOT NULL, target_sha256 TEXT NOT NULL,
                    lease_json TEXT NOT NULL, status TEXT NOT NULL,
                    event_sha256 TEXT, updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS local_authority_engine_starts (
                    engine_run_id TEXT PRIMARY KEY, engine_spec_sha256 TEXT NOT NULL,
                    retrieval_profile_sha256 TEXT NOT NULL, operation_id TEXT NOT NULL,
                    lease_id TEXT NOT NULL, supervisor_generation INTEGER NOT NULL,
                    restart_limit INTEGER NOT NULL, claimed_at REAL NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS local_authority_engine_one_start_per_spec
                    ON local_authority_engine_starts(engine_spec_sha256);
                CREATE TABLE IF NOT EXISTS local_authority_engine_lease_versions (
                    operation_id TEXT NOT NULL REFERENCES local_authority_operations(operation_id),
                    lease_sha256 TEXT NOT NULL, lease_json TEXT NOT NULL,
                    PRIMARY KEY (operation_id, lease_sha256)
                );
                CREATE TABLE IF NOT EXISTS local_authority_operation_dependencies (
                    operation_id TEXT NOT NULL REFERENCES local_authority_operations(operation_id),
                    receipt_id TEXT NOT NULL REFERENCES local_authority_receipts(receipt_id),
                    PRIMARY KEY (operation_id, receipt_id)
                );
                CREATE TABLE IF NOT EXISTS local_authority_observed_reads (
                    operation_id TEXT PRIMARY KEY REFERENCES local_authority_operations(operation_id),
                    host_principal_id TEXT NOT NULL, receipt_id TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS local_authority_observed_host_idx
                    ON local_authority_observed_reads(host_principal_id);
                CREATE INDEX IF NOT EXISTS local_authority_observed_receipt_idx
                    ON local_authority_observed_reads(receipt_id);
                CREATE TABLE IF NOT EXISTS local_authority_host_event_requests (
                    peer_uid INTEGER NOT NULL, request_id TEXT NOT NULL,
                    request_sha256 TEXT NOT NULL, generation INTEGER NOT NULL,
                    operation_id TEXT NOT NULL UNIQUE, updated_at REAL NOT NULL,
                    PRIMARY KEY(peer_uid,request_id)
                );
                CREATE TABLE IF NOT EXISTS local_authority_admissions (
                    lease_id TEXT PRIMARY KEY, receipt_id TEXT NOT NULL,
                    operation_id TEXT NOT NULL, request_sha256 TEXT NOT NULL,
                    expires_at REAL NOT NULL, admission_json TEXT NOT NULL,
                    UNIQUE(operation_id)
                );
                CREATE TABLE IF NOT EXISTS local_authority_read_admissions (
                    lease_id TEXT PRIMARY KEY, receipt_id TEXT NOT NULL,
                    operation_id TEXT NOT NULL UNIQUE, request_sha256 TEXT NOT NULL,
                    expires_at REAL NOT NULL, admission_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS local_authority_historical_admissions (
                    lease_id TEXT PRIMARY KEY, receipt_id TEXT NOT NULL,
                    operation_id TEXT NOT NULL UNIQUE, request_sha256 TEXT NOT NULL,
                    expires_at REAL NOT NULL, admission_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS local_authority_audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT, audit_id TEXT NOT NULL UNIQUE,
                    operation_id TEXT NOT NULL,
                    actor_uid INTEGER NOT NULL, action TEXT NOT NULL, target_sha256 TEXT NOT NULL,
                    result_sha256 TEXT NOT NULL, signed_audit_json TEXT NOT NULL, created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS local_authority_principal_nonces (
                    key_sha256 TEXT NOT NULL, request_id TEXT NOT NULL, received_at REAL NOT NULL,
                    PRIMARY KEY (key_sha256, request_id)
                );
                CREATE TABLE IF NOT EXISTS local_authority_principal_configuration (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), config_sha256 TEXT NOT NULL
                );
            """)
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS local_authority_one_receipt_per_operation "
                       "ON local_authority_receipts(operation_id)")
            db.execute("BEGIN IMMEDIATE")
            principal_config = {"mode": "keys" if self.principal_grants else "uid", "grants": [
                {**grant.claims(), "signature": grant.signature}
                for grant, _ in (self.principal_grants[key] for key in sorted(self.principal_grants))]}
            if self.cross_uid_socket_gid is not None:
                principal_config["cross_uid_socket_gid"] = self.cross_uid_socket_gid
            principal_sha = sha256_bytes(canonical_json(principal_config))
            configured = db.execute("SELECT config_sha256 FROM local_authority_principal_configuration WHERE singleton=1").fetchone()
            if configured is None:
                if self.principal_grants and db.execute("SELECT 1 FROM local_authority_receipts LIMIT 1").fetchone():
                    raise AuthorityError("A key-principal host needs a separate authority ledger.")
                db.execute("INSERT INTO local_authority_principal_configuration VALUES (1,?)", (principal_sha,))
            elif configured["config_sha256"] != principal_sha:
                raise AuthorityError("The authority ledger is bound to a different principal configuration.")
            prior = db.execute("SELECT policy_json,policy_sha256 FROM local_authority_policy WHERE singleton=1").fetchone()
            current = canonical_json({**self.policy.claims(), "policy_sha256": self.policy.policy_sha256,
                                      "bootstrap_signature": self.policy.bootstrap_signature}).decode()
            if prior is None:
                db.execute(
                    "INSERT INTO local_authority_policy VALUES (1,?,?,1,NULL,NULL)",
                    (current, self.policy.policy_sha256),
                )
                self._append_audit(db, "bootstrap:" + self.policy.policy_sha256,
                                   self.policy.principal_uid, "delegation_bootstrap",
                                   self.policy.policy_sha256, {"active": True})
            elif prior["policy_sha256"] != self.policy.policy_sha256 or prior["policy_json"] != current:
                raise AuthorityError("Stored authority policy differs from the externally approved bootstrap.")
            else:
                audit_id = "delegation_bootstrap:bootstrap:" + self.policy.policy_sha256
                saved = db.execute("SELECT signed_audit_json FROM local_authority_audit WHERE audit_id=?",
                                   (audit_id,)).fetchone()
                if saved is None:
                    self._append_audit(db, "bootstrap:" + self.policy.policy_sha256,
                                       self.policy.principal_uid, "delegation_bootstrap",
                                       self.policy.policy_sha256, {"active": True})
                elif not _signed_object_valid(self.signer, json.loads(saved["signed_audit_json"])):
                    raise AuthorityError("Stored delegation bootstrap audit is invalid.")
            db.commit()

    def _check_cross_uid_socket_parent(self):
        from .protected_workspace import _libc, _require_no_acl
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        descriptors = []
        try:
            descriptors.append(os.open("/", flags))
            for component in self.socket_path.parent.parts[1:]:
                descriptors.append(os.open(component, flags, dir_fd=descriptors[-1]))
            library = _libc()
            for index, fd in enumerate(descriptors):
                info = os.fstat(fd)
                mode = stat.S_IMODE(info.st_mode)
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()} or mode & 0o022):
                    raise AuthorityError("Authority socket parent chain is writable by another user.")
                _require_no_acl(library, fd)
                if index == len(descriptors) - 1 and (info.st_uid != os.geteuid()
                        or info.st_gid != self.cross_uid_socket_gid or mode != 0o710):
                    raise AuthorityError("Cross-user authority socket directory must be host-owned mode 0710.")
        except OSError as exc:
            raise AuthorityError("Authority socket parent chain is unavailable.") from exc
        finally:
            for fd in reversed(descriptors):
                os.close(fd)

    def start(self):
        if self._server is not None:
            return self
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        parent_stat = self.socket_path.parent.stat()
        if self.cross_uid_socket_gid is None:
            if (parent_stat.st_uid != os.geteuid()
                    or stat.S_IMODE(parent_stat.st_mode) & 0o077):
                raise AuthorityError("Authority socket directory must be service-owned and owner-only.")
        else:
            self._check_cross_uid_socket_parent()
        if self.socket_path.exists():
            raise AuthorityError("Authority socket path already exists.")
        service = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(inner):
                try:
                    if service.cross_uid_socket_gid is not None:
                        inner.request.settimeout(5)
                    peer_uid = _peer_uid(inner.request)
                    if (peer_uid != service.policy.principal_uid
                            and (service.cross_uid_socket_gid is None
                                 or peer_uid not in {grant.principal_uid for grant, _ in service.principal_grants.values()})):
                        raise AuthorityError("Local peer UID is not delegated by the host policy.")
                    raw = inner.rfile.readline(_MAX_FRAME + 1)
                    request = _decode_frame(raw)
                    peer_uid = service._authenticate_request(peer_uid, request)
                    result = service._dispatch(peer_uid, request["command"], request["payload"])
                    response = {"version": _PROTOCOL_VERSION, "request_id": request["request_id"],
                                "result": result}
                except Exception as exc:
                    response = {"version": _PROTOCOL_VERSION,
                                "request_id": None if "request" not in locals() else request.get("request_id"),
                                "error": str(exc) if isinstance(exc, AuthorityError) else "Authority command failed."}
                _sign_object(service.signer, response)
                encoded = canonical_json(response) + b"\n"
                if len(encoded) <= _MAX_FRAME:
                    inner.wfile.write(encoded)

        if self.cross_uid_socket_gid is None:
            server_type = socketserver.ThreadingUnixStreamServer
        else:
            class BoundedServer(socketserver.ThreadingUnixStreamServer):
                def __init__(inner, *args):
                    inner._slots = threading.BoundedSemaphore(64)
                    super().__init__(*args)

                def process_request(inner, request, client_address):
                    if not inner._slots.acquire(blocking=False):
                        inner.shutdown_request(request)
                        return
                    try:
                        super().process_request(request, client_address)
                    except BaseException:
                        inner._slots.release()
                        raise

                def process_request_thread(inner, request, client_address):
                    try:
                        super().process_request_thread(request, client_address)
                    finally:
                        inner._slots.release()

            server_type = BoundedServer
        self._server = server_type(str(self.socket_path), Handler)
        if self.cross_uid_socket_gid is None:
            os.chmod(self.socket_path, 0o600)
        else:
            os.chown(self.socket_path, -1, self.cross_uid_socket_gid)
            os.chmod(self.socket_path, 0o660)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, name="ub-local-authority", daemon=True)
        self._thread.start()
        return self

    def _authenticate_request(self, peer_uid, request):
        if not self.principal_grants:
            if "principal_proof" in request:
                raise AuthorityError("This authority does not admit key principals.")
            return peer_uid
        proof = request.get("principal_proof")
        if not isinstance(proof, Mapping) or set(proof) != {"key_sha256", "issued_at", "signature"}:
            raise AuthorityError("A signed principal request is required.")
        entry = self.principal_grants.get(proof.get("key_sha256"))
        issued = proof.get("issued_at")
        if (entry is None or type(issued) not in {int, float} or not math.isfinite(issued)
                or abs(time.time() - issued) > 30):
            raise AuthorityError("The principal proof is unknown or outside its time limit.")
        grant, verifier = entry
        if time.time() >= grant.expires_at or peer_uid != grant.principal_uid:
            raise AuthorityError("The principal key grant is not current.")
        try:
            signature = base64.b64decode(proof["signature"], validate=True)
        except Exception as exc:
            raise AuthorityError("The principal request signature is invalid.") from exc
        body = {key: value for key, value in request.items() if key != "principal_proof"}
        signed = {**body, "key_sha256": grant.key_sha256, "issued_at": issued}
        if not verifier.verify(canonical_json(signed), signature):
            raise AuthorityError("The principal request signature is invalid.")
        with self._connect() as db:
            try:
                db.execute("INSERT INTO local_authority_principal_nonces VALUES (?,?,?)",
                           (grant.key_sha256, request["request_id"], time.time()))
            except sqlite3.IntegrityError as exc:
                raise AuthorityError("The principal request nonce was already used.") from exc
        return _KeyPeer(peer_uid, grant)

    def close(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=5)
            self._server = None
            self._thread = None
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass

    def _dispatch(self, peer_uid: int, command: str, payload: Mapping[str, Any]):
        if not isinstance(payload, Mapping):
            raise AuthorityError("Authority command payload must be an object.")
        routes = {
            "receipt.issue": self._issue_receipt,
            "receipt.verify": self._verify_receipt_rpc,
            "receipt.status": self._receipt_status,
            "authority.admit": self._admit_current,
            "authority.historical_read": self._admit_historical_read,
            "operation.acquire": self._acquire_operation,
            "observed_read.acquire": self._acquire_observed_read,
            "host_event_request.acquire": self._acquire_host_event_request,
            "host_history_disclosure.acquire": self._acquire_host_history_disclosure,
            "host_event_operation.acquire": self._acquire_host_event_operation,
            "host_event_authority.admit": self._admit_host_event,
            "host_event_operation.recover": self._recover_host_event_operation,
            "operation.check": self._check_operation,
            "engine.native_check": self._native_engine_check,
            "engine.claim_start": self._claim_engine_start,
            "engine.renew": self._renew_engine_lease,
            "operation.release": self._release_operation,
            "operation.recover": self._recover_operation,
            "freeze.approve": self._approve_freeze,
            "freeze.verify_approval": self._verify_approval_rpc,
            "freeze.issue_receipt": self._issue_freeze_receipt,
            "freeze.admit": self._admit_freeze,
            "freeze.check": self._check_freeze_lease,
            "freeze.release": self._release_freeze_lease,
            "freeze.recover": self._recover_freeze,
            "freeze.dependencies": self._freeze_dependencies,
            "receipt.revoke": self._revoke_receipt,
            "delegation.revoke": self._revoke_delegation,
        }
        action = routes.get(command)
        if action is None:
            raise AuthorityError("Unknown local authority command.")
        return action(peer_uid, payload)

    def _verify_host_event_write(self, db, peer_uid, token, event_request, receipt, expected, operation_id):
        """Check a held host token against the exact client event request."""
        from .authority import authority_operation_sha256
        from .public_planning import _target

        if (not isinstance(peer_uid, _KeyPeer)
                or _HOST_EVENT_REQUEST_PERMISSION not in peer_uid.grant.allowed_actions
                or not isinstance(token, Mapping) or not isinstance(event_request, Mapping)
                or not isinstance(receipt, Mapping)
                or set(event_request) != {"receipt", "target", "operation_id", "event_type", "payload", "operation_receipts"}
                or not isinstance(event_request["payload"], Mapping)
                or not isinstance(event_request["operation_receipts"], list)
                or event_request["receipt"] != receipt or event_request["target"] != receipt.get("target")
                or event_request["operation_id"] != operation_id
                or not isinstance(expected, Mapping)
                or {key: value for key, value in expected.items() if key != "operation_sha256"} != receipt.get("target")):
            raise AuthorityError("Host-mediated writes need the exact signed event request.")
        target = _target(event_request["target"])
        actions = {"runtime_initialized": "context_run_create", "context_task_claimed": "context_task_claim",
                   "context_task_submitted": "context_task_submit", "context_task_accepted": "context_task_accept",
                   "task_map_amended": "context_task_map_amend"}
        is_map = event_request["event_type"] == "task_map_amended"
        run_id = (target.workflow_stream.removeprefix("context-task-map:") if is_map
                  else event_request["payload"].get("run_id"))
        expected_stream = ("context-task-map:" if is_map else "context-run:")
        if (not isinstance(run_id, str) or not run_id
                or (is_map and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", run_id) is None)
                or target.workflow_stream != expected_stream + run_id
                or (is_map and event_request["operation_receipts"] != [])
                or actions.get(event_request["event_type"]) != target.action
                or receipt.get("operation_sha256") != authority_operation_sha256(
                    target, event_request["event_type"], event_request["payload"])):
            raise AuthorityError("The host event does not match its exact signed operation.")
        self._read_active_policy(db, peer_uid, _HOST_EVENT_REQUEST_PERMISSION,
                                 ("host-event-ipc:context_event.commit",))
        row = db.execute("SELECT lease_json,status FROM local_authority_operations WHERE operation_id=?",
                         (token.get("operation_id"),)).fetchone()
        request_row = db.execute("SELECT request_sha256,generation,operation_id FROM local_authority_host_event_requests "
            "WHERE peer_uid=? AND request_id=?", (token.get("external_peer_uid"), token.get("request_id"))).fetchone()
        if (row is None or row["status"] != "held" or json.loads(row["lease_json"]) != dict(token)
                or not _signed_object_valid(self.signer, token) or token.get("operation_kind") != "host_event_request"
                or token.get("principal_id") != _principal_id(peer_uid)
                or token.get("receipt_id") != receipt.get("receipt_id")
                or token.get("operation_sha256") != receipt.get("operation_sha256")
                or token.get("target_sha256") != _target_sha(receipt["target"])
                or token.get("event_type") != event_request["event_type"] or token.get("run_id") != run_id
                or request_row is None or request_row["operation_id"] != token.get("operation_id")
                or request_row["generation"] != token.get("generation")):
            raise AuthorityError("The exact host event request lease is not held.")
        request_sha = sha256_bytes(canonical_json({
            "peer_uid": token["external_peer_uid"], "principal_id": token["authority_principal_id"],
            "request_id": token["request_id"], "nonce": token["nonce"], "operation": "context_event.commit",
            "payload_sha256": sha256_bytes(canonical_json(event_request)), "receipt": receipt,
            "target": receipt["target"], "permission": "write", "receipt_operation_id": operation_id,
            "event_type": event_request["event_type"], "run_id": run_id,
        }))
        if request_sha != token.get("request_sha256") or request_sha != request_row["request_sha256"]:
            raise AuthorityError("The host event request differs from its exact admitted payload.")
        principal = self._verified_receipt(db, peer_uid, receipt, expected, "read", operation_id)
        actor = principal["principal_id"]
        actor_entry = self.principal_grants.get(actor.removeprefix("local-key:"))
        if (actor != token.get("authority_principal_id") or actor_entry is None
                or actor_entry[0].principal_id != actor or actor_entry[0].principal_uid != token["external_peer_uid"]
                or time.time() >= actor_entry[0].expires_at or target.action not in actor_entry[0].allowed_actions
                or not set(target.scope).issubset(actor_entry[0].allowed_scopes)):
            raise AuthorityError("The client principal is not current for this host event.")
        return principal

    def _receipt_status(self, peer_uid, payload):
        if (not isinstance(peer_uid, _KeyPeer)
                or _HOST_EVENT_REQUEST_PERMISSION not in peer_uid.grant.allowed_actions
                or set(payload) != {"receipt_id"} or not _text(payload.get("receipt_id"))):
            raise AuthorityError("Receipt status needs an exact host-authorized identity.")
        with self._connect() as db:
            self._read_active_policy(db, peer_uid, _HOST_EVENT_REQUEST_PERMISSION,
                                     ("host-event-ipc:receipt.status",))
            row = db.execute("SELECT revoked_at FROM local_authority_receipts WHERE receipt_id=?",
                             (payload["receipt_id"],)).fetchone()
            if row is None:
                raise AuthorityError("The exact receipt is not present in the host ledger.")
            return {"receipt_id": payload["receipt_id"], "revoked": row["revoked_at"] is not None}

    def _acquire_host_history_disclosure(self, peer_uid, payload):
        """Fence every retained event receipt until a history response is sent."""
        required = {"run_id", "history_sha256", "receipts", "operation", "operation_id"}
        recipient_binding = isinstance(payload, Mapping) and payload.get("operation") == "context_recipient.binding"
        task_map_binding = isinstance(payload, Mapping) and payload.get("operation") == "context_task_map.binding"
        delivery_binding = isinstance(payload, Mapping) and payload.get("operation") == "context_delivery_set.binding"
        if recipient_binding:
            required |= {"identity_sha256", "thread_id", "recipient_receipt", "recipient_principal_id", "recipient_issuer"}
        if task_map_binding:
            required |= {"map_stream"}
        if delivery_binding:
            required |= {"delivery_stream", "genesis_receipt", "base"}
        if (not isinstance(peer_uid, _KeyPeer)
                or _HOST_EVENT_REQUEST_PERMISSION not in peer_uid.grant.allowed_actions
                or not isinstance(payload, Mapping) or set(payload) != required
                or not _text(payload["run_id"]) or len(payload["run_id"]) > 128
                or not _is_sha(payload["history_sha256"])
                or payload["operation"] not in {"context_history.binding", "context_history.read", "context_recipient.binding", "context_task_map.binding", "context_delivery_set.binding"}
                or not _text(payload["operation_id"]) or len(payload["operation_id"]) > 128
                or not isinstance(payload["receipts"], list) or not 1 <= len(payload["receipts"]) <= 4096
                or any(not isinstance(item, Mapping) for item in payload["receipts"])
                or (task_map_binding and (re.fullmatch(r"[A-Za-z0-9._-]{1,128}", payload["run_id"]) is None
                    or payload.get("map_stream") != "context-task-map:" + payload["run_id"]))
                or (delivery_binding and (re.fullmatch(r"[A-Za-z0-9._-]{1,128}", payload["run_id"]) is None
                    or not isinstance(payload.get("delivery_stream"), str)
                    or re.fullmatch(r"context-(?:source-)?delivery:[0-9a-f]{64}", payload["delivery_stream"]) is None
                    or not isinstance(payload.get("genesis_receipt"), Mapping)
                    or not isinstance(payload.get("base"), Mapping)))
                or (recipient_binding and (not _is_sha(payload["identity_sha256"])
                    or not _text(payload["thread_id"]) or len(payload["thread_id"]) > 256
                    or not isinstance(payload["recipient_receipt"], Mapping)
                    or not _text(payload["recipient_principal_id"]) or not _text(payload["recipient_issuer"])) )):
            raise AuthorityError("History disclosure needs an exact host-authorized receipt set.")
        receipts = payload["receipts"]
        ids = [item.get("receipt_id") for item in receipts]
        descriptor_fields = ({"receipt_id", "receipt_sha256", "identity"} if delivery_binding
                             else {"receipt_id", "receipt_sha256"})
        if (any(not _text(item) for item in ids) or ids != sorted(set(ids))
                or any(set(item) != descriptor_fields or not _is_sha(item.get("receipt_sha256"))
                       for item in receipts)):
            raise AuthorityError("History disclosure receipts do not match the exact run.")
        request_sha = sha256_bytes(canonical_json(payload))
        operation_id = payload["operation_id"]
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._read_active_policy(db, peer_uid, _HOST_EVENT_REQUEST_PERMISSION,
                                     ("host-event-ipc:" + payload["operation"],))
            if db.execute("SELECT 1 FROM local_authority_operations WHERE operation_id=?", (operation_id,)).fetchone():
                raise AuthorityError("History disclosure operation ID is already in use.")
            if db.execute("SELECT COUNT(*) FROM local_authority_operations WHERE status='held'").fetchone()[0] >= _HOST_EVENT_REQUEST_LIMIT:
                raise AuthorityError("Host event IPC authority capacity is exhausted.")
            genesis = []
            for descriptor in receipts:
                row = db.execute("SELECT receipt_json FROM local_authority_receipts WHERE receipt_id=?",
                                 (descriptor["receipt_id"],)).fetchone()
                if row is None:
                    raise AuthorityError("A history event receipt is absent from the host ledger.")
                receipt = json.loads(row["receipt_json"])
                action = receipt.get("action")
                if delivery_binding:
                    allowed_actions = {"context_delivery", "context_source_delivery"}
                    expected_stream = payload["delivery_stream"]
                else:
                    allowed_actions = ({"context_run_create", "context_task_map_amend", "context_task_claim",
                                        "context_task_submit", "context_task_accept"} if task_map_binding else
                                       {"context_run_create", "context_task_claim", "context_task_submit", "context_task_accept"})
                    expected_stream = (payload["map_stream"] if task_map_binding and action == "context_task_map_amend"
                                       else "context-run:" + payload["run_id"])
                if (sha256_bytes(canonical_json(receipt)) != descriptor["receipt_sha256"]
                        or action not in allowed_actions or not isinstance(receipt.get("target"), Mapping)
                        or receipt["target"].get("workflow_stream") != expected_stream):
                    raise AuthorityError("History disclosure receipts do not match the exact run.")
                self._verified_receipt(db, peer_uid, receipt,
                    {**receipt["target"], "operation_sha256": receipt.get("operation_sha256")},
                    "read", receipt.get("operation_id"))
                if receipt["action"] == "context_run_create":
                    genesis.append(receipt)
                if task_map_binding and action == "context_task_map_amend":
                    operation = db.execute("SELECT status,receipt_id,event_sha256,lease_json FROM local_authority_operations "
                                           "WHERE operation_id=?", (receipt.get("operation_id"),)).fetchone()
                    if operation is None or operation["status"] != "committed" or operation["receipt_id"] != receipt["receipt_id"]:
                        raise AuthorityError("Task map binding needs committed map receipts.")
                    retained = json.loads(operation["lease_json"])
                    if (not _signed_object_valid(self.signer, retained)
                            or retained.get("operation_id") != receipt.get("operation_id")
                            or retained.get("receipt_id") != receipt["receipt_id"]
                            or retained.get("operation_sha256") != receipt.get("operation_sha256")
                            or retained.get("target_sha256") != _target_sha(receipt["target"])
                            or not _is_sha(operation["event_sha256"])):
                        raise AuthorityError("A retained task map authority is invalid.")
            dependency_ids = []
            recipient_receipt_id = None
            if recipient_binding:
                if len(genesis) != 1:
                    raise AuthorityError("Recipient binding needs one committed run genesis.")
                dependency_ids = self._recipient_run_dependencies(db, peer_uid, genesis[0])
                recipient = payload["recipient_receipt"]
                if (recipient.get("action") not in {"context_page_read", "context_source_read"}
                        or not isinstance(recipient.get("target"), Mapping)
                        or not _text(recipient.get("operation_id")) or not _is_sha(recipient.get("operation_sha256"))):
                    raise AuthorityError("Recipient binding needs a signed page or source read.")
                principal = self._verified_receipt(db, peer_uid, recipient,
                    {**recipient["target"], "operation_sha256": recipient["operation_sha256"]},
                    "read", recipient["operation_id"])
                if ((principal["principal_id"], principal["issuer"]) !=
                        (payload["recipient_principal_id"], payload["recipient_issuer"])
                        or principal["principal_id"] == _principal_id(peer_uid)):
                    raise AuthorityError("Recipient binding needs the exact separate read principal.")
                recipient_receipt_id = recipient["receipt_id"]
            if delivery_binding:
                base = payload["base"]
                base_fields = {"run_id", "stream", "task_id", "revision_sha256", "packet_sha256",
                               "page_bytes", "principal_id", "issuer"}
                if (set(base) != base_fields or base.get("run_id") != payload["run_id"]
                        or not _text(base.get("stream")) or not _text(base.get("task_id"))
                        or not _is_sha(base.get("revision_sha256")) or not _is_sha(base.get("packet_sha256"))
                        or type(base.get("page_bytes")) is not int or not 1024 <= base["page_bytes"] <= 65536
                        or not _text(base.get("principal_id")) or not _text(base.get("issuer"))):
                    raise AuthorityError("Delivery binding needs the exact task delivery base.")
                delivery_prefix = ("context-source-delivery:" if payload["delivery_stream"].startswith(
                    "context-source-delivery:") else "context-delivery:")
                expected_stream = delivery_prefix + sha256_bytes(canonical_json(base))
                if payload["delivery_stream"] != expected_stream:
                    raise AuthorityError("Delivery binding stream does not match its exact task base.")
                genesis_receipt = payload["genesis_receipt"]
                if (genesis_receipt.get("action") != "context_run_create"
                        or not isinstance(genesis_receipt.get("target"), Mapping)
                        or genesis_receipt["target"].get("workflow_stream") != "context-run:" + payload["run_id"]
                        or not _text(genesis_receipt.get("operation_id"))
                        or not _is_sha(genesis_receipt.get("operation_sha256"))):
                    raise AuthorityError("Delivery binding needs the exact committed run genesis.")
                self._verified_receipt(db, peer_uid, genesis_receipt,
                    {**genesis_receipt["target"], "operation_sha256": genesis_receipt["operation_sha256"]},
                    "read", genesis_receipt["operation_id"])
                genesis_operation = db.execute(
                    "SELECT status,receipt_id,event_sha256,lease_json FROM local_authority_operations WHERE operation_id=?",
                    (genesis_receipt["operation_id"],)).fetchone()
                if (genesis_operation is None or genesis_operation["status"] != "committed"
                        or genesis_operation["receipt_id"] != genesis_receipt["receipt_id"]
                        or not _is_sha(genesis_operation["event_sha256"])):
                    raise AuthorityError("Delivery binding needs a committed run genesis.")
                genesis_lease = json.loads(genesis_operation["lease_json"])
                if (not _signed_object_valid(self.signer, genesis_lease)
                        or genesis_lease.get("operation_id") != genesis_receipt["operation_id"]
                        or genesis_lease.get("receipt_id") != genesis_receipt["receipt_id"]
                        or genesis_lease.get("operation_sha256") != genesis_receipt["operation_sha256"]
                        or genesis_lease.get("target_sha256") != _target_sha(genesis_receipt["target"])):
                    raise AuthorityError("The retained run genesis authority is invalid.")
                run_dependencies = self._recipient_run_dependencies(db, peer_uid, genesis_receipt)
                freeze_receipts = []
                for receipt_id in run_dependencies:
                    freeze_row = db.execute("SELECT receipt_json FROM local_authority_receipts WHERE receipt_id=?",
                                            (receipt_id,)).fetchone()
                    if freeze_row is not None:
                        candidate = json.loads(freeze_row["receipt_json"])
                        if candidate.get("action") == "planning_freeze":
                            freeze_receipts.append(candidate)
                if len(freeze_receipts) != 1 or freeze_receipts[0].get("target", {}).get("workflow_stream") != base["stream"]:
                    raise AuthorityError("Delivery task base does not match the run freeze stream.")
                freeze_receipt = freeze_receipts[0]
                freeze_operation = db.execute(
                    "SELECT * FROM local_authority_freezes WHERE operation_id=?",
                    (freeze_receipt.get("operation_id"),)).fetchone()
                if freeze_operation is None or (freeze_operation["status"], freeze_operation["receipt_id"],
                        freeze_operation["event_sha256"]) != (
                            "committed", freeze_receipt["receipt_id"], base["revision_sha256"]):
                    raise AuthorityError("Delivery task revision does not match the committed freeze event.")
                freeze_inventory = json.loads(freeze_operation["dependencies_json"])
                freeze_lease = json.loads(freeze_operation["lease_json"])
                if (not _signed_object_valid(self.signer, freeze_lease)
                        or freeze_lease.get("operation_id") != freeze_receipt["operation_id"]
                        or freeze_lease.get("request_sha256") != freeze_operation["request_sha256"]
                        or freeze_lease.get("dependency_set_sha256") != freeze_operation["dependency_set_sha256"]
                        or context_identity_sha256("freeze_dependencies", {"dependencies": freeze_inventory})
                           != freeze_operation["dependency_set_sha256"]
                        or not any(isinstance(ref, list) and len(ref) == 4
                                   and ref[0] == freeze_receipt["receipt_id"]
                                   and ref[1] == freeze_receipt["operation_id"]
                                   for ref in freeze_lease.get("delegation_refs", ()) )):
                    raise AuthorityError("The committed plan freeze authority is invalid.")
                for descriptor in receipts:
                    row = db.execute("SELECT receipt_json,revoked_at FROM local_authority_receipts WHERE receipt_id=?",
                                     (descriptor["receipt_id"],)).fetchone()
                    if row is None or row["revoked_at"] is not None:
                        raise AuthorityError("A delivery event receipt is absent or revoked.")
                    delivery_receipt = json.loads(row["receipt_json"])
                    action = delivery_receipt.get("action")
                    expected_action = ("context_source_delivery" if payload["delivery_stream"].startswith("context-source-delivery:")
                                       else "context_delivery")
                    identity = descriptor["identity"]
                    identity_fields = (base_fields | ({"source_ref", "artifact_ref"} if expected_action == "context_source_delivery"
                                                      else {"page_index", "page_sha256"}))
                    expected_scope_prefix = ("context:source-delivery:" if expected_action == "context_source_delivery"
                                             else "context:delivery:")
                    if (not isinstance(identity, Mapping) or set(identity) != identity_fields
                            or any(identity.get(key) != base.get(key) for key in base_fields)
                            or (expected_action == "context_delivery" and (
                                type(identity.get("page_index")) is not int or identity["page_index"] < 0
                                or not _is_sha(identity.get("page_sha256"))))
                            or (expected_action == "context_source_delivery" and (
                                not isinstance(identity.get("source_ref"), Mapping)
                                or set(identity["source_ref"]) != {"id", "revision", "kind", "schema_version", "content_sha256"}
                                or not isinstance(identity.get("artifact_ref"), Mapping)
                                or set(identity["artifact_ref"]) != {"digest", "media_type", "byte_length"}
                                or not _is_sha(identity["source_ref"].get("content_sha256"))
                                or not _is_sha(identity["artifact_ref"].get("digest"))
                                or type(identity["artifact_ref"].get("byte_length")) is not int
                                or identity["artifact_ref"]["byte_length"] < 0))):
                        raise AuthorityError("Delivery receipt does not bind one exact page or source identity.")
                    if expected_action == "context_source_delivery":
                        from .contracts import ArtifactReference
                        from .identity import RecordRef
                        try:
                            RecordRef.from_value(identity["source_ref"])
                            ArtifactReference(**identity["artifact_ref"])
                        except ValidationError as exc:
                            raise AuthorityError("Delivery source identity is invalid.") from exc
                    if (sha256_bytes(canonical_json(delivery_receipt)) != descriptor["receipt_sha256"]
                            or action != expected_action
                            or not isinstance(delivery_receipt.get("target"), Mapping)
                            or delivery_receipt["target"].get("workflow_stream") != payload["delivery_stream"]
                            or not isinstance(delivery_receipt["target"].get("target_record_ref"), Mapping)
                            or delivery_receipt["target"]["target_record_ref"].get("id") != base["task_id"]
                            or delivery_receipt["target"].get("scope") != [expected_scope_prefix + sha256_bytes(canonical_json(identity))]):
                        raise AuthorityError("Delivery receipts do not match the exact delivery stream.")
                    delivery_principal = self._verified_receipt(db, peer_uid, delivery_receipt,
                        {**delivery_receipt["target"], "operation_sha256": delivery_receipt["operation_sha256"]},
                        "read", delivery_receipt["operation_id"])
                    if (delivery_principal["principal_id"], delivery_principal["issuer"]) != (
                            base["principal_id"], base["issuer"]):
                        raise AuthorityError("Delivery receipt differs from the signed recipient identity.")
                    operation = db.execute(
                        "SELECT status,receipt_id,event_sha256,lease_json FROM local_authority_operations WHERE operation_id=?",
                        (delivery_receipt["operation_id"],)).fetchone()
                    if (operation is None or operation["status"] != "committed"
                            or operation["receipt_id"] != delivery_receipt["receipt_id"]
                            or not _is_sha(operation["event_sha256"])):
                        raise AuthorityError("A delivery receipt does not name a committed event.")
                    retained = json.loads(operation["lease_json"])
                    if (not _signed_object_valid(self.signer, retained)
                            or retained.get("operation_id") != delivery_receipt["operation_id"]
                            or retained.get("receipt_id") != delivery_receipt["receipt_id"]
                            or retained.get("operation_sha256") != delivery_receipt["operation_sha256"]
                            or retained.get("target_sha256") != _target_sha(delivery_receipt["target"])):
                        raise AuthorityError("A retained delivery event authority is invalid.")
                dependency_ids = run_dependencies + [genesis_receipt["receipt_id"]]
            if task_map_binding:
                if len(genesis) != 1:
                    raise AuthorityError("Task map binding needs one committed run genesis.")
                dependency_ids = self._recipient_run_dependencies(db, peer_uid, genesis[0])
            lease = {"version": 1, "lease_id": uuid.uuid4().hex, "operation_id": operation_id,
                     "operation_kind": "host_history_disclosure", "principal_id": _principal_id(peer_uid),
                     "issuer": self.policy.issuer, "receipt_id": ids[0], "operation_sha256": request_sha,
                     "target_sha256": payload["history_sha256"], "history_sha256": payload["history_sha256"],
                     "run_id": payload["run_id"], "receipt_ids": ids,
                     "expires_at": time.time() + 120, "deadline_semantics": "recovery_alert_only"}
            if recipient_binding:
                lease.update({"identity_sha256": payload["identity_sha256"], "thread_id": payload["thread_id"],
                              "run_dependency_receipt_ids": dependency_ids, "recipient_receipt_id": recipient_receipt_id,
                              "recipient_principal_id": payload["recipient_principal_id"],
                              "recipient_issuer": payload["recipient_issuer"]})
            if task_map_binding:
                lease.update({"map_stream": payload["map_stream"], "run_dependency_receipt_ids": dependency_ids})
            if delivery_binding:
                lease.update({"delivery_stream": payload["delivery_stream"],
                              "delivery_base": json_value(payload["base"]),
                              "delivery_identities": [{"receipt_id": item["receipt_id"],
                                                       "identity": json_value(item["identity"])}
                                                      for item in receipts],
                              "run_dependency_receipt_ids": [item for item in dependency_ids
                                                             if item != payload["genesis_receipt"]["receipt_id"]],
                              "run_genesis_receipt_id": payload["genesis_receipt"]["receipt_id"]})
            _sign_object(self.signer, lease)
            db.execute("INSERT INTO local_authority_operations VALUES (?,?,?,?,?,'held',NULL,?)",
                       (operation_id, ids[0], request_sha, payload["history_sha256"],
                        canonical_json(lease).decode(), time.time()))
            db.executemany("INSERT INTO local_authority_operation_dependencies VALUES (?,?)",
                           ((operation_id, receipt_id) for receipt_id in sorted(
                               set(ids) | set(dependency_ids) | ({recipient_receipt_id} if recipient_binding else set()))))
            db.commit()
        return lease

    def _recipient_run_dependencies(self, db, peer_uid, genesis):
        """Check and return the committed genesis dependency receipt IDs."""
        operation_id = genesis["operation_id"]
        operation = db.execute("SELECT status,receipt_id,event_sha256,lease_json FROM local_authority_operations "
                               "WHERE operation_id=?", (operation_id,)).fetchone()
        if operation is None or operation["status"] != "committed" or operation["receipt_id"] != genesis["receipt_id"]:
            raise AuthorityError("Recipient binding needs a committed run genesis.")
        retained = json.loads(operation["lease_json"])
        if (not _signed_object_valid(self.signer, retained) or retained.get("operation_id") != operation_id
                or retained.get("receipt_id") != genesis["receipt_id"]
                or retained.get("operation_sha256") != genesis.get("operation_sha256")
                or retained.get("target_sha256") != _target_sha(genesis["target"])
                or not _is_sha(operation["event_sha256"])):
            raise AuthorityError("The retained run genesis authority is invalid.")
        rows = db.execute("SELECT d.receipt_id,r.receipt_json FROM local_authority_operation_dependencies d "
                          "JOIN local_authority_receipts r ON r.receipt_id=d.receipt_id "
                          "WHERE d.operation_id=? ORDER BY d.receipt_id", (operation_id,)).fetchall()
        ids = [row["receipt_id"] for row in rows]
        digest = sha256_bytes(b"spec-relay/index-receipt-dependencies/v1\0" + canonical_json(ids))
        if not ids or retained.get("dependency_receipts_sha256") != digest:
            raise AuthorityError("The run genesis dependencies do not match its host lease.")
        actions = []
        for row in rows:
            receipt = json.loads(row["receipt_json"])
            if receipt.get("action") not in {"planning_freeze", "source_approval", "context_frozen_bundle_publish"}:
                raise AuthorityError("The run genesis has an unsupported dependency.")
            self._verified_receipt(db, peer_uid, receipt,
                {**receipt["target"], "operation_sha256": receipt.get("operation_sha256")},
                "read", receipt.get("operation_id"))
            actions.append(receipt["action"])
        if actions.count("planning_freeze") != 1 or actions.count("context_frozen_bundle_publish") != 1:
            raise AuthorityError("The run genesis needs one freeze and one publication dependency.")
        return ids

    def _acquire_observed_read(self, peer_uid, payload):
        if not isinstance(peer_uid, _KeyPeer):
            raise AuthorityError("Observed reads need a separate host principal credential.")
        if (set(payload) != {"kind", "request", "operation_id"}
                or payload["kind"] not in {"page", "source"} or not isinstance(payload["request"], Mapping)
                or not _text(payload["operation_id"]) or len(payload["operation_id"]) > 128):
            raise AuthorityError("Observed read admission needs an exact bounded request.")
        kind, request, operation_id = payload["kind"], payload["request"], payload["operation_id"]
        read = request.get("page" if kind == "page" else "source")
        if not isinstance(read, Mapping) or not isinstance(read.get("receipt"), Mapping) or not isinstance(read.get("target"), Mapping):
            raise AuthorityError("Observed read needs its exact authorized receipt and target.")
        receipt, target = read["receipt"], read["target"]
        action = "context_page_read" if kind == "page" else "context_source_read"
        expected_id = read.get("task_id" if kind == "page" else "source_id")
        record = target.get("target_record_ref")
        if (target.get("action") != action or target.get("workflow_stream") != read.get("stream")
                or not isinstance(record, Mapping) or record.get("id") != expected_id
                or receipt.get("target") != target or receipt.get("action") != action
                or receipt.get("operation_id") != read.get("operation_id")
                or not _is_sha(receipt.get("operation_sha256"))):
            raise AuthorityError("Observed read receipt does not match its requested source or task.")
        digest = sha256_bytes(canonical_json({"kind": kind, "request": request}))
        expected = {**target, "operation_sha256": receipt["operation_sha256"]}
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._read_active_policy(db, peer_uid, "context_observed_read_admit", tuple(target.get("scope", ())))
            principal = self._verified_receipt(db, peer_uid, receipt, expected, "read", read["operation_id"])
            host_principal = _principal_id(peer_uid)
            if principal["principal_id"] == host_principal:
                raise AuthorityError("Observed reads need distinct host and recipient principals.")
            prior = db.execute("SELECT lease_json,status FROM local_authority_operations WHERE operation_id=?",
                               (operation_id,)).fetchone()
            if prior is not None:
                lease = json.loads(prior["lease_json"])
                if (prior["status"] != "held" or lease.get("operation_kind") != "context_observed_read"
                        or lease.get("request_sha256") != digest or lease.get("receipt_id") != receipt["receipt_id"]
                        or lease.get("principal_id") != host_principal
                        or lease.get("recipient_principal_id") != principal["principal_id"]
                        or not _signed_object_valid(self.signer, lease)):
                    raise AuthorityError("Observed read operation already binds another request.")
            else:
                counts = db.execute("SELECT COUNT(*), SUM(CASE WHEN r.host_principal_id=? THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN r.receipt_id=? THEN 1 ELSE 0 END) FROM local_authority_observed_reads r "
                    "JOIN local_authority_operations o ON o.operation_id=r.operation_id WHERE o.status='held'",
                    (host_principal, receipt["receipt_id"])).fetchone()
                if (counts[0] >= _OBSERVED_GLOBAL_LIMIT or (counts[1] or 0) >= _OBSERVED_HOST_LIMIT
                        or (counts[2] or 0) >= _OBSERVED_RECEIPT_LIMIT):
                    raise AuthorityError("Observed read host capacity is exhausted.")
                lease = {"version": 1, "lease_id": uuid.uuid4().hex, "operation_id": operation_id,
                         "operation_kind": "context_observed_read", "request_sha256": digest,
                         "receipt_id": receipt["receipt_id"], "operation_sha256": digest,
                         "target_sha256": _target_sha(target), "principal_id": host_principal,
                         "recipient_principal_id": principal["principal_id"], "recipient_issuer": principal["issuer"],
                         "issuer": principal["issuer"], "expires_at": min(time.time() + 120, receipt["expires_at"]),
                         "deadline_semantics": "recovery_alert_only"}
                _sign_object(self.signer, lease)
                db.execute("INSERT INTO local_authority_operations VALUES (?,?,?,?,?,'held',NULL,?)",
                           (operation_id, receipt["receipt_id"], digest, lease["target_sha256"],
                            canonical_json(lease).decode(), time.time()))
                db.execute("INSERT INTO local_authority_observed_reads VALUES (?,?,?)",
                           (operation_id, host_principal, receipt["receipt_id"]))
            db.commit()
        return lease

    def _acquire_host_event_request(self, peer_uid, payload):
        """Hold current receipt and delegation fences for one IPC disclosure."""
        from .public_planning import _target
        required = {"peer_uid", "principal_id", "request_id", "nonce", "operation", "payload_sha256",
                    "receipt", "target", "permission", "receipt_operation_id", "event_type", "run_id"}
        if (not isinstance(payload, Mapping) or set(payload) != required
                or not isinstance(peer_uid, _KeyPeer)
                or _HOST_EVENT_REQUEST_PERMISSION not in peer_uid.grant.allowed_actions
                or type(payload["peer_uid"]) is not int or payload["peer_uid"] < 0
                or not _text(payload["principal_id"])
                or not re.fullmatch(r"[0-9a-f]{64}", payload["request_id"])
                or not re.fullmatch(r"[0-9a-f]{32}", payload["nonce"])
                or payload["operation"] not in {"context_event.commit", "context_history.binding", "context_history.read"}
                or not _is_sha(payload["payload_sha256"])
                or not isinstance(payload["receipt"], Mapping)
                or not isinstance(payload["target"], Mapping)
                or payload["permission"] not in {"read", "write"}
                or not _text(payload["receipt_operation_id"])
                or not _text(payload["event_type"]) or not _text(payload["run_id"])):
            raise AuthorityError("Host event IPC admission needs an exact bounded request and signed receipt.")
        receipt, target = payload["receipt"], payload["target"]
        target_type = _target(target)
        action_by_event = {
            "runtime_initialized": "context_run_create",
            "context_task_claimed": "context_task_claim",
            "context_task_submitted": "context_task_submit",
            "context_task_accepted": "context_task_accept",
            "task_map_amended": "context_task_map_amend",
        }
        if payload["operation"] == "context_event.commit":
            if (payload["permission"] != "write"
                    or action_by_event.get(payload["event_type"]) != target_type.action):
                raise AuthorityError("The host request permission does not match its exact lifecycle event action.")
        elif payload["operation"] == "context_history.binding":
            if (payload["permission"] != "read"
                    or payload["event_type"] != "context_run_history_binding"
                    or target_type.action != payload["event_type"]
                    or target_type.scope != ("context:run-history-binding:" + payload["run_id"],)):
                raise AuthorityError("The host history binding request lacks its exact read action and scope.")
        else:
            digest_scope = (len(target_type.scope) == 1
                            and target_type.scope[0].startswith("context:run-history:")
                            and _is_sha(target_type.scope[0].removeprefix("context:run-history:")))
            run_scope = target_type.scope == ("context:run-history-run:" + payload["run_id"],)
            if (payload["permission"] != "read"
                    or payload["event_type"] != "context_run_history_read"
                    or target_type.action != payload["event_type"]
                    or not (digest_scope or run_scope)):
                raise AuthorityError("The host history read request lacks its exact read action and scope.")
        stream_prefix = ("context-task-map:" if payload["operation"] == "context_event.commit"
                         and payload["event_type"] == "task_map_amended" else "context-run:")
        if ((stream_prefix == "context-task-map:" and re.fullmatch(
                r"[A-Za-z0-9._-]{1,128}", payload["run_id"]) is None)
                or target_type.workflow_stream != stream_prefix + payload["run_id"]):
            raise AuthorityError("Host event request run ID differs from its bound target stream.")
        expected_scope = ("host-event-ipc:" + payload["operation"],)
        if (receipt.get("target") != target
                or receipt.get("action") != target_type.action
                or receipt.get("operation_id") != payload["receipt_operation_id"]
                or not _finite_number(receipt.get("expires_at"))
                or not _is_sha(receipt.get("operation_sha256"))):
            raise AuthorityError("Host event IPC receipt does not bind its exact target and operation.")
        request_sha = sha256_bytes(canonical_json({
            "peer_uid": payload["peer_uid"], "principal_id": payload["principal_id"],
            "request_id": payload["request_id"], "nonce": payload["nonce"],
            "operation": payload["operation"],
            "payload_sha256": payload["payload_sha256"], "receipt": receipt,
            "target": target, "permission": payload["permission"],
            "receipt_operation_id": payload["receipt_operation_id"],
            "event_type": payload["event_type"], "run_id": payload["run_id"],
        }))
        request_op = f"host-event-ipc:{payload['peer_uid']}:{payload['request_id']}"
        now = time.time()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._read_active_policy(db, peer_uid, _HOST_EVENT_REQUEST_PERMISSION, expected_scope)
            principal = self._verified_receipt(
                db, peer_uid, receipt,
                {**target, "operation_sha256": receipt["operation_sha256"]},
                "read", payload["receipt_operation_id"],
            )
            if principal["principal_id"] != payload["principal_id"]:
                raise AuthorityError("The signed receipt principal differs from the configured IPC principal.")
            key_id = principal["principal_id"].removeprefix("local-key:")
            client = self.principal_grants.get(key_id)
            if (client is None or client[0].principal_id != principal["principal_id"]
                    or client[0].principal_uid != payload["peer_uid"]
                    or time.time() >= client[0].expires_at
                    or target_type.action not in client[0].allowed_actions
                    or not set(target_type.scope).issubset(client[0].allowed_scopes)):
                raise AuthorityError("The signed receipt principal is not current for this IPC peer.")
            prior = db.execute(
                "SELECT request_sha256,generation,operation_id FROM local_authority_host_event_requests "
                "WHERE peer_uid=? AND request_id=?", (payload["peer_uid"], payload["request_id"]),
            ).fetchone()
            if prior is not None and prior["request_sha256"] != request_sha:
                raise AuthorityError("Host event IPC request ID already binds another exact request.")
            if prior is not None:
                saved = db.execute("SELECT lease_json,status FROM local_authority_operations WHERE operation_id=?",
                                   (prior["operation_id"],)).fetchone()
                if saved is None:
                    raise AuthorityError("The retained host event IPC authority lease is missing.")
                saved_lease = json.loads(saved["lease_json"])
                if (saved_lease.get("request_sha256") != request_sha
                        or saved_lease.get("request_id") != payload["request_id"]
                        or saved_lease.get("nonce") != payload["nonce"]
                        or saved_lease.get("event_type") != payload["event_type"]
                        or saved_lease.get("run_id") != payload["run_id"]
                        or saved_lease.get("external_peer_uid") != payload["peer_uid"]
                        or saved_lease.get("generation") != prior["generation"]
                        or not _signed_object_valid(self.signer, saved_lease)):
                    raise AuthorityError("The retained host event IPC authority lease is not authentic.")
                if saved["status"] == "held":
                    raise AuthorityError("An earlier host event IPC disclosure is still held; supervisor recovery is required.")
                if saved["status"] != "released":
                    raise AuthorityError("The prior host event IPC request has a terminal outcome.")
                generation = prior["generation"] + 1
                if generation >= _HOST_EVENT_REQUEST_GENERATION_LIMIT:
                    raise AuthorityError("The host event request reached its retry limit.")
            else:
                count = db.execute("SELECT COUNT(*) FROM local_authority_host_event_requests").fetchone()[0]
                if count >= _HOST_EVENT_REQUEST_LIMIT:
                    raise AuthorityError("The durable host event IPC authority ledger is full.")
                generation = 0
            held = db.execute("SELECT COUNT(*) FROM local_authority_operations WHERE status='held'").fetchone()[0]
            if held >= _HOST_EVENT_REQUEST_LIMIT:
                raise AuthorityError("Host event IPC authority capacity is exhausted.")
            operation_id = request_op + ":" + str(generation)
            target_sha = _target_sha(target)
            lease = {
                "version": 1, "lease_id": uuid.uuid4().hex, "operation_id": operation_id,
                "operation_kind": "host_event_request", "request_id": payload["request_id"],
                "nonce": payload["nonce"], "event_type": payload["event_type"],
                "run_id": payload["run_id"],
                "generation": generation, "external_peer_uid": payload["peer_uid"],
                "principal_id": _principal_id(peer_uid),
                "authority_principal_id": principal["principal_id"],
                "issuer": principal["issuer"], "receipt_id": receipt["receipt_id"],
                "operation_sha256": receipt["operation_sha256"], "target_sha256": target_sha,
                "request_sha256": request_sha,
                "expires_at": min(now + 120, receipt.get("expires_at", now + 120)),
                "deadline_semantics": "recovery_alert_only",
            }
            _sign_object(self.signer, lease)
            db.execute("INSERT INTO local_authority_operations VALUES (?,?,?,?,?,'held',NULL,?)",
                       (operation_id, receipt["receipt_id"], receipt["operation_sha256"], target_sha,
                        canonical_json(lease).decode(), now))
            if prior is None:
                db.execute("INSERT INTO local_authority_host_event_requests VALUES (?,?,?,?,?,?)",
                           (payload["peer_uid"], payload["request_id"], request_sha,
                            generation, operation_id, now))
            else:
                db.execute("UPDATE local_authority_host_event_requests SET generation=?,operation_id=?,updated_at=? "
                           "WHERE peer_uid=? AND request_id=?",
                           (generation, operation_id, now, payload["peer_uid"], payload["request_id"]))
            db.commit()
        return lease

    def _read_active_policy(self, db, peer_uid: int, action: str, scope: tuple[str, ...]):
        row = db.execute("SELECT policy_json,active FROM local_authority_policy WHERE singleton=1").fetchone()
        if row is None or not row["active"]:
            raise AuthorityError("No active host delegation policy is installed.")
        policy = json.loads(row["policy_json"])
        cross_uid_key = (self.cross_uid_socket_gid is not None and isinstance(peer_uid, _KeyPeer)
                         and int(peer_uid) == peer_uid.grant.principal_uid)
        if ((peer_uid != policy["principal_uid"] and not cross_uid_key) or time.time() >= policy["expires_at"]
                or action not in policy["allowed_actions"]
                or not set(scope).issubset(policy["allowed_scopes"])):
            raise AuthorityError("The current host delegation does not permit this exact operation.")
        if isinstance(peer_uid, _KeyPeer) and (time.time() >= peer_uid.grant.expires_at
                or action not in peer_uid.grant.allowed_actions or not set(scope) <= set(peer_uid.grant.allowed_scopes)):
            raise AuthorityError("The principal key grant does not permit this exact operation.")
        return policy

    def _issue_receipt(self, peer_uid, payload):
        expected = payload.get("expected")
        operation_id = payload.get("operation_id")
        operation_sha = payload.get("operation_sha256")
        if (not isinstance(expected, Mapping) or not _text(operation_id) or not _is_sha(operation_sha)
                or set(payload) != {"expected", "operation_id", "operation_sha256"}):
            raise AuthorityError("Receipt request must bind one exact target and operation.")
        scope = tuple(expected.get("scope", ()))
        action = expected.get("action")
        if not _text(action) or not scope:
            raise AuthorityError("Receipt request has no exact action or scope.")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            policy = self._read_active_policy(db, peer_uid, action, scope)
            _require_policy_target(policy, expected)
            prior = db.execute("SELECT receipt_json,operation_sha256,target_sha256 "
                               ",revoked_at FROM local_authority_receipts WHERE operation_id=?",
                               (operation_id,)).fetchone()
            if prior is not None:
                if (prior["operation_sha256"] != operation_sha
                        or prior["target_sha256"] != _target_sha(expected)):
                    raise AuthorityError("Operation ID already binds another authority receipt.")
                if prior["revoked_at"] is not None:
                    raise AuthorityError("The idempotent authority receipt was revoked.")
                saved = json.loads(prior["receipt_json"])
                _verify_receipt(self.signer, saved)
                if self._receipt_principal(saved, policy) != _principal_id(peer_uid):
                    raise AuthorityError("The operation receipt belongs to another principal.")
                db.commit()
                return saved
            receipt = _make_receipt(policy, expected, operation_id, operation_sha)
            if isinstance(peer_uid, _KeyPeer):
                receipt["principal_key_sha256"] = peer_uid.grant.key_sha256
                receipt["expires_at"] = min(receipt["expires_at"], peer_uid.grant.expires_at)
            _sign_object(self.signer, receipt)
            _store_receipt(db, receipt)
            self._append_audit(db, operation_id, peer_uid, "receipt_issue",
                               _target_sha(expected), {"receipt_id": receipt["receipt_id"]})
            db.commit()
        return receipt

    def _verify_receipt_rpc(self, peer_uid, payload):
        receipt = payload.get("receipt")
        with self._connect() as db:
            _verify_receipt(self.signer, receipt)
            row = db.execute("SELECT receipt_json,operation_id,operation_sha256,target_sha256,revoked_at "
                             "FROM local_authority_receipts WHERE receipt_id=?",
                             (receipt["receipt_id"],)).fetchone()
            _require_stored_receipt(row, receipt)
            policy = self._read_active_policy(db, peer_uid, receipt["action"], tuple(receipt["scope"]))
            if not _receipt_matches_policy(receipt, policy):
                raise AuthorityError("The signed receipt does not match current host delegation.")
        return {"principal_id": self._receipt_principal(receipt, policy), "issuer": policy["issuer"]}

    def _receipt_principal(self, receipt, policy):
        key = receipt.get("principal_key_sha256")
        if self.principal_grants:
            if key not in self.principal_grants:
                raise AuthorityError("The receipt principal key is not pinned by this host.")
            return self.principal_grants[key][0].principal_id
        if key is not None:
            raise AuthorityError("This authority does not admit key-principal receipts.")
        return f"local-uid:{policy['principal_uid']}"

    def _require_held_freeze(self, db, receipt, operation_id):
        freeze = db.execute("SELECT status,receipt_id,operation_sha256,lease_json "
                            "FROM local_authority_freezes WHERE operation_id=?", (operation_id,)).fetchone()
        if (freeze is None or freeze["status"] != "held"
                or freeze["receipt_id"] != receipt["receipt_id"]
                or freeze["operation_sha256"] != receipt["operation_sha256"]):
            raise AuthorityError("A planning-freeze write needs its exact held whole-operation lease.")
        lease = json.loads(freeze["lease_json"])
        if (not _signed_object_valid(self.signer, lease)
                or lease.get("operation_id") != operation_id
                or lease.get("final_operation_sha256") != receipt["operation_sha256"]
                or not _finite_number(lease.get("expires_at"))
                or time.time() >= lease["expires_at"]):
            raise AuthorityError("The planning-freeze lease does not bind the exact final operation.")

    def _acquire_host_event_operation(self, peer_uid, payload):
        fields = {"receipt", "expected", "operation_id", "dependencies", "host_request_token", "event_request"}
        if (set(payload) != fields or not isinstance(payload["event_request"], Mapping)
                or payload["dependencies"] != payload["event_request"].get("operation_receipts")):
            raise AuthorityError("Host event operation needs exact receipt dependencies.")
        base = {key: payload[key] for key in ("receipt", "expected", "operation_id", "dependencies")}
        return self._acquire_operation(peer_uid, base, host_event=(payload["host_request_token"], payload["event_request"]))

    def _acquire_operation(self, peer_uid, payload, host_event=None):
        if set(payload) not in ({"receipt", "expected", "operation_id"},
                                {"receipt", "expected", "operation_id", "dependencies"}):
            raise AuthorityError("Operation lease request has invalid fields.")
        receipt, expected, operation_id = payload["receipt"], payload["expected"], payload["operation_id"]
        dependencies = payload.get("dependencies", [])
        if not isinstance(dependencies, list) or len(dependencies) > 4097:
            raise AuthorityError("Operation dependencies exceed the host limit.")
        if not isinstance(expected, Mapping) or expected.get("action") == "planning_freeze":
            raise AuthorityError("Operation lease needs a non-freeze authority target.")
        if expected.get("action") == "retrieval_index_build":
            if not dependencies or any(not isinstance(item, Mapping) for item in dependencies):
                raise AuthorityError("Index publication needs its exact source receipt dependencies.")
            dependency_ids = [item.get("receipt_id") for item in dependencies]
            if (any(not _text(item) for item in dependency_ids)
                    or dependency_ids != sorted(set(dependency_ids))):
                raise AuthorityError("Index dependencies must use unique sorted receipt IDs.")
            dependency_sha = sha256_bytes(b"spec-relay/index-receipt-dependencies/v1\0" + canonical_json(dependency_ids))
            if expected.get("dependency_receipts_sha256") != dependency_sha:
                raise AuthorityError("Index receipt does not bind its exact source dependencies.")
        elif expected.get("action") in {"context_frozen_bundle_publish", "context_run_create"}:
            if not dependencies or any(not isinstance(item, Mapping) for item in dependencies):
                raise AuthorityError("Envelope publication needs its freeze and source receipts.")
            dependency_ids = [item.get("receipt_id") for item in dependencies]
            freezes = [item for item in dependencies if item.get("action") == "planning_freeze"]
            publications = [item for item in dependencies if item.get("action") == "context_frozen_bundle_publish"]
            is_run = expected.get("action") == "context_run_create"
            if (any(not _text(item) for item in dependency_ids)
                    or dependency_ids != sorted(set(dependency_ids)) or len(freezes) != 1
                    or len(publications) != (1 if is_run else 0)
                    or any(item.get("action") not in {"planning_freeze", "source_approval", "context_frozen_bundle_publish"}
                           for item in dependencies)):
                raise AuthorityError("Envelope publication dependencies are invalid.")
            freeze_target = freezes[0].get("target", {})
            if any(freeze_target.get(key) != expected.get(key) for key in
                   ("target_record_ref", "source_record_refs", "graph_binding_sha256", "report_set_sha256", "policy_sha256")):
                raise AuthorityError("Envelope publication does not match its freeze receipt.")
            if is_run and any(publications[0].get("target", {}).get(key) != expected.get(key) for key in
                              ("target_record_ref", "source_record_refs", "graph_binding_sha256", "report_set_sha256", "policy_sha256")):
                raise AuthorityError("Run creation does not match its published envelope.")
            dependency_sha = sha256_bytes(b"spec-relay/index-receipt-dependencies/v1\0" + canonical_json(dependency_ids))
        elif expected.get("action") in {"profile_artifact_read", "profile_artifact_write"}:
            if len(dependencies) != 1 or not isinstance(dependencies[0], Mapping):
                raise AuthorityError("Artifact reads need one exact host capability receipt.")
            capability = dependencies[0]
            grant_action = ("profile_artifact_grant" if expected.get("action") == "profile_artifact_read"
                            else "profile_artifact_write_grant")
            if (capability.get("action") != grant_action
                    or capability.get("target", {}).get("artifact_access_sha256") != expected.get("artifact_access_sha256")
                    or capability.get("receipt_id") != expected.get("artifact_capability_receipt_id")):
                raise AuthorityError("Artifact lease does not bind its exact capability.")
            dependency_ids, dependency_sha = [capability.get("receipt_id")], None
            if not _text(dependency_ids[0]) or not _is_sha(expected.get("artifact_access_sha256")):
                raise AuthorityError("Artifact capability identity is invalid.")
        elif expected.get("action") == "retrieval_query_read":
            if not dependencies or any(not isinstance(item, Mapping) for item in dependencies):
                raise AuthorityError("Query reads need exact host receipt dependencies.")
            dependency_ids = [item.get("receipt_id") for item in dependencies]
            if any(not _text(item) for item in dependency_ids) or dependency_ids != sorted(set(dependency_ids)):
                raise AuthorityError("Query dependencies must use unique sorted receipt IDs.")
            dependency_sha = sha256_bytes(b"spec-relay/index-receipt-dependencies/v1\0" + canonical_json(dependency_ids))
            query = [item for item in dependencies if item.get("action") == "retrieval_query"]
            if (len(query) != 1 or query[0].get("target", {}).get("query_policy_sha256") != expected.get("query_policy_sha256")
                    or expected.get("dependency_receipts_sha256") != dependency_sha):
                raise AuthorityError("Query lease does not bind its exact host dependencies.")
        elif expected.get("action") == "retrieval_engine_run":
            if len(dependencies) != 3 or any(not isinstance(item, Mapping) for item in dependencies):
                raise AuthorityError("Engine execution needs exact launch, qualification, and profile receipts.")
            dependency_ids = [item.get("receipt_id") for item in dependencies]
            if any(not _text(item) for item in dependency_ids) or dependency_ids != sorted(set(dependency_ids)):
                raise AuthorityError("Engine dependencies must use unique sorted receipt IDs.")
            dependency_sha = sha256_bytes(b"spec-relay/index-receipt-dependencies/v1\0" + canonical_json(dependency_ids))
            qualifications = [item for item in dependencies if item.get("action") == "retrieval_engine_qualification"]
            launches = [item for item in dependencies if item.get("action") == "retrieval_engine_launch"]
            profiles = [item for item in dependencies if item.get("action") == "retrieval_profile_admission"]
            if (len(qualifications) != 1 or len(launches) != 1 or len(profiles) != 1
                    or not _is_sha(expected.get("retrieval_profile_sha256"))
                    or profiles[0].get("target", {}).get("profile_sha256") != expected["retrieval_profile_sha256"]
                    or tuple(profiles[0].get("scope", ())) != ("retrieval:profile:" + expected["retrieval_profile_sha256"],)
                    or not _is_sha(expected.get("engine_spec_sha256"))
                    or not _text(expected.get("engine_run_id")) or len(expected["engine_run_id"]) > 128
                    or not re.fullmatch(r"[A-Za-z0-9._:-]+", expected["engine_run_id"])
                    or type(expected.get("restart_limit")) is not int or not 1 <= expected["restart_limit"] <= 8
                    or tuple(expected.get("scope", ())) != ("retrieval:engine:" + expected["engine_spec_sha256"],)
                    or type(expected.get("supervisor_generation")) is not int or expected["supervisor_generation"] < 1
                    or expected.get("dependency_receipts_sha256") != dependency_sha
                    or any(item.get("target", {}).get("engine_spec_sha256") != expected["engine_spec_sha256"]
                           or item.get("target", {}).get("qualification_status") != "passed" for item in qualifications + launches)
                    or launches[0].get("target", {}).get("qualification_receipt_id") != qualifications[0].get("receipt_id")
                    or launches[0].get("target", {}).get("qualification_report_sha256")
                       != qualifications[0].get("target", {}).get("qualification_report_sha256")):
                raise AuthorityError("Engine execution does not bind its exact qualified generation.")
        elif dependencies:
            raise AuthorityError("This operation cannot request receipt dependencies.")
        else:
            dependency_ids, dependency_sha = [], None
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            principal = (self._verified_receipt(db, peer_uid, receipt, expected, "write", operation_id)
                         if host_event is None else
                         self._verify_host_event_write(db, peer_uid, *host_event, receipt, expected, operation_id))
            if expected.get("action") in {"context_frozen_bundle_publish", "context_run_create"}:
                freeze = freezes[0]
                row = db.execute("SELECT * FROM local_authority_freezes WHERE operation_id=?",
                                 (freeze.get("operation_id"),)).fetchone()
                if row is None or row["status"] != "committed" or row["receipt_id"] != freeze["receipt_id"]:
                    raise AuthorityError("Envelope publication needs a committed host freeze.")
                host_lease = json.loads(row["lease_json"])
                inventory = json.loads(row["dependencies_json"])
                if (not _signed_object_valid(self.signer, host_lease)
                        or host_lease.get("operation_id") != freeze["operation_id"]
                        or host_lease.get("dependency_set_sha256") != row["dependency_set_sha256"]
                        or context_identity_sha256("freeze_dependencies", {"dependencies": inventory}) != row["dependency_set_sha256"]
                        or not any(isinstance(ref, list) and len(ref) == 4
                                   and ref[0] == freeze["receipt_id"] and ref[1] == freeze["operation_id"]
                                   for ref in host_lease.get("delegation_refs", ()))
                        or sorted(item.get("receipt_id") for item in inventory) !=
                           sorted(item["receipt_id"] for item in dependencies if item.get("action") == "source_approval")
                        or sorted(canonical_json(item.get("source_ref")) for item in inventory) !=
                           sorted(canonical_json(item) for item in freeze_target.get("source_record_refs", ()))):
                    raise AuthorityError("Envelope publication dependencies differ from the host freeze.")
                if expected.get("action") == "context_run_create":
                    publication = publications[0]
                    published = db.execute("SELECT status,receipt_id,event_sha256,lease_json FROM local_authority_operations WHERE operation_id=?",
                                           (publication.get("operation_id"),)).fetchone()
                    published_dependencies = [item["receipt_id"] for item in db.execute(
                        "SELECT receipt_id FROM local_authority_operation_dependencies WHERE operation_id=? ORDER BY receipt_id",
                        (publication.get("operation_id"),))]
                    required_dependencies = sorted(item["receipt_id"] for item in dependencies
                                                   if item.get("action") != "context_frozen_bundle_publish")
                    if (published is None or published["status"] != "committed"
                            or published["receipt_id"] != publication["receipt_id"]
                            or not _is_sha(published["event_sha256"])
                            or published_dependencies != required_dependencies
                            or not _signed_object_valid(self.signer, json.loads(published["lease_json"]))
                            or json.loads(published["lease_json"]).get("receipt_id") != publication["receipt_id"]
                            or json.loads(published["lease_json"]).get("operation_id") != publication.get("operation_id")
                            or json.loads(published["lease_json"]).get("operation_sha256") != publication.get("operation_sha256")
                            or json.loads(published["lease_json"]).get("target_sha256") != _target_sha(publication["target"])):
                        raise AuthorityError("Run creation needs a committed host publication.")
            for dependency in dependencies:
                allowed = {"source_approval", "planning_freeze", "retrieval_source_read", "retrieval_profile_admission"}
                if expected.get("action") in {"context_frozen_bundle_publish", "context_run_create"}:
                    allowed = {"planning_freeze", "source_approval", "context_frozen_bundle_publish"}
                elif expected.get("action") in {"profile_artifact_read", "profile_artifact_write"}:
                    allowed = {"profile_artifact_grant" if expected.get("action") == "profile_artifact_read"
                               else "profile_artifact_write_grant"}
                elif expected.get("action") == "retrieval_query_read":
                    allowed |= {"profile_artifact_grant", "retrieval_query", "retrieval_index_build"}
                elif expected.get("action") == "retrieval_engine_run":
                    allowed = {"retrieval_engine_qualification", "retrieval_engine_launch", "retrieval_profile_admission"}
                if dependency.get("action") not in allowed:
                    raise AuthorityError("Index dependency has an unsupported authority action.")
                dependency_principal = self._verified_receipt(db, peer_uid, dependency,
                    {**dependency["target"], "operation_sha256": dependency["operation_sha256"]},
                    "read", dependency["operation_id"])
                if (expected.get("action") == "retrieval_engine_run"
                        and (dependency_principal["principal_id"], dependency_principal["issuer"])
                            != (principal["principal_id"], principal["issuer"])):
                    raise AuthorityError("Engine receipts must share the same host identity.")
            target_sha = _target_sha(receipt["target"])
            row = db.execute("SELECT * FROM local_authority_operations WHERE operation_id=?", (operation_id,)).fetchone()
            if row is not None:
                if (row["status"] != "held" or row["receipt_id"] != receipt["receipt_id"]
                        or row["operation_sha256"] != receipt["operation_sha256"] or row["target_sha256"] != target_sha):
                    raise AuthorityError("Operation ID already binds another lease or outcome.")
                lease = json.loads(row["lease_json"])
                if (host_event is not None and (lease.get("host_principal_id") != _principal_id(peer_uid)
                        or lease.get("host_request_operation_id") != host_event[0].get("operation_id"))):
                    raise AuthorityError("The saved operation belongs to another host event request.")
                saved_dependencies = [item["receipt_id"] for item in db.execute(
                    "SELECT receipt_id FROM local_authority_operation_dependencies WHERE operation_id=? ORDER BY receipt_id",
                    (operation_id,))]
                if saved_dependencies != dependency_ids:
                    raise AuthorityError("Operation lease binds a different dependency set.")
                if not _signed_object_valid(self.signer, lease):
                    raise AuthorityError("Saved operation lease signature is invalid.")
            else:
                lease = {"version": 1, "lease_id": uuid.uuid4().hex, "operation_id": operation_id,
                         "receipt_id": receipt["receipt_id"], "operation_sha256": receipt["operation_sha256"],
                         "target_sha256": target_sha, "principal_id": principal["principal_id"],
                         "issuer": principal["issuer"], "expires_at": time.time() + self.freeze_lease_ttl_seconds}
                if host_event is not None:
                    lease["host_principal_id"] = _principal_id(peer_uid)
                    lease["host_request_operation_id"] = host_event[0]["operation_id"]
                if expected.get("action") in {"profile_artifact_read", "profile_artifact_write", "retrieval_query_read", "retrieval_engine_run"}:
                    lease["operation_kind"] = expected["action"]
                    lease["expires_at"] = min(time.time() + 30, receipt["expires_at"],
                                              *(item["expires_at"] for item in dependencies))
                elif expected.get("action") in {"context_frozen_bundle_publish", "context_run_create"}:
                    lease["expires_at"] = min(lease["expires_at"], receipt["expires_at"],
                                              *(item["expires_at"] for item in dependencies))
                if dependency_sha is not None:
                    lease["dependency_receipts_sha256"] = dependency_sha
                _sign_object(self.signer, lease)
                db.execute("INSERT INTO local_authority_operations VALUES (?,?,?,?,?,'held',NULL,?)",
                           (operation_id, receipt["receipt_id"], receipt["operation_sha256"], target_sha,
                            canonical_json(lease).decode(), time.time()))
                db.executemany("INSERT INTO local_authority_operation_dependencies VALUES (?,?)",
                               ((operation_id, receipt_id) for receipt_id in dependency_ids))
            db.commit()
        return lease

    def _check_operation(self, peer_uid, payload):
        lease = payload.get("lease")
        if set(payload) != {"lease"} or not isinstance(lease, Mapping):
            raise AuthorityError("Operation check needs one exact lease.")
        with self._connect() as db:
            row = db.execute("SELECT lease_json,status FROM local_authority_operations WHERE operation_id=?",
                             (lease.get("operation_id"),)).fetchone()
        if row is None or row["status"] != "held":
            return False
        saved = json.loads(row["lease_json"])
        if saved.get("host_principal_id") is not None:
            if not isinstance(peer_uid, _KeyPeer) or saved.get("host_principal_id") != _principal_id(peer_uid):
                raise AuthorityError("The operation lease belongs to another principal.")
            with self._connect() as db:
                host_request = db.execute("SELECT status FROM local_authority_operations WHERE operation_id=?",
                                          (saved.get("host_request_operation_id"),)).fetchone()
            if host_request is None or host_request["status"] != "held":
                return False
        elif isinstance(peer_uid, _KeyPeer) and saved.get("principal_id") != _principal_id(peer_uid):
            raise AuthorityError("The operation lease belongs to another principal.")
        with self._connect() as db:
            matches = self._engine_lease_matches(db, saved, lease)
            if (matches and saved.get("operation_kind") == "host_history_disclosure"
                    and ("map_stream" in saved or "delivery_stream" in saved)):
                rows = db.execute("SELECT r.receipt_id,r.receipt_json FROM local_authority_operation_dependencies d "
                                  "JOIN local_authority_receipts r ON r.receipt_id=d.receipt_id "
                                  "WHERE d.operation_id=? ORDER BY d.receipt_id", (lease["operation_id"],)).fetchall()
                try:
                    expected_ids = sorted(set(saved["receipt_ids"]) | set(saved["run_dependency_receipt_ids"]))
                    if "delivery_stream" in saved:
                        expected_ids = sorted(set(expected_ids) | {saved["run_genesis_receipt_id"]})
                    if [row["receipt_id"] for row in rows] != expected_ids:
                        return False
                    for row in rows:
                        receipt = json.loads(row["receipt_json"])
                        self._verified_receipt(db, peer_uid, receipt,
                            {**receipt["target"], "operation_sha256": receipt.get("operation_sha256")},
                            "read", receipt.get("operation_id"))
                        if "delivery_stream" in saved and receipt["receipt_id"] in saved["receipt_ids"]:
                            base = saved.get("delivery_base")
                            identities = saved.get("delivery_identities")
                            prefix = ("context-source-delivery:" if saved["delivery_stream"].startswith(
                                "context-source-delivery:") else "context-delivery:")
                            if (not isinstance(base, Mapping) or not isinstance(identities, list)
                                    or saved["delivery_stream"] != prefix + sha256_bytes(canonical_json(base))):
                                return False
                            identity_rows = [item for item in identities
                                             if isinstance(item, Mapping) and item.get("receipt_id") == receipt["receipt_id"]]
                            if len(identity_rows) != 1 or not isinstance(identity_rows[0].get("identity"), Mapping):
                                return False
                            identity = identity_rows[0]["identity"]
                            scope_prefix = ("context:source-delivery:" if prefix == "context-source-delivery:"
                                            else "context:delivery:")
                            if (any(identity.get(key) != base.get(key) for key in base)
                                    or receipt.get("target", {}).get("scope") != [
                                        scope_prefix + sha256_bytes(canonical_json(identity))]):
                                return False
                            expected_action = ("context_source_delivery"
                                if saved["delivery_stream"].startswith("context-source-delivery:")
                                else "context_delivery")
                            operation = db.execute(
                                "SELECT status,receipt_id,event_sha256,lease_json FROM local_authority_operations "
                                "WHERE operation_id=?", (receipt["operation_id"],)).fetchone()
                            if (receipt.get("action") != expected_action
                                    or receipt.get("target", {}).get("workflow_stream") != saved["delivery_stream"]
                                    or operation is None or operation["status"] != "committed"
                                    or operation["receipt_id"] != receipt["receipt_id"]
                                    or not _is_sha(operation["event_sha256"])):
                                return False
                            retained = json.loads(operation["lease_json"])
                            if (not _signed_object_valid(self.signer, retained)
                                    or retained.get("operation_id") != receipt["operation_id"]
                                    or retained.get("receipt_id") != receipt["receipt_id"]
                                    or retained.get("operation_sha256") != receipt["operation_sha256"]
                                    or retained.get("target_sha256") != _target_sha(receipt["target"])):
                                return False
                        if ("delivery_stream" in saved
                                and receipt["receipt_id"] == saved["run_genesis_receipt_id"]
                                and (receipt.get("action") != "context_run_create"
                                    or receipt.get("target", {}).get("workflow_stream") != "context-run:" + saved["run_id"])):
                            return False
                        if ("delivery_stream" in saved
                                and receipt["receipt_id"] == saved["run_genesis_receipt_id"]):
                            if sorted(self._recipient_run_dependencies(db, peer_uid, receipt)) != sorted(
                                    saved["run_dependency_receipt_ids"]):
                                return False
                except (AuthorityError, KeyError, TypeError, ValueError):
                    return False
        return (matches and _signed_object_valid(self.signer, lease)
                and (lease.get("operation_kind") in {"context_observed_read", "host_event_request", "host_history_disclosure"}
                     and lease.get("deadline_semantics") == "recovery_alert_only"
                     or time.time() < lease["expires_at"]))

    def _engine_lease_matches(self, db, current, lease):
        if current == dict(lease):
            return True
        if lease.get("operation_kind") != "retrieval_engine_run":
            return False
        encoded = canonical_json(dict(lease)).decode()
        row = db.execute("SELECT lease_json FROM local_authority_engine_lease_versions WHERE operation_id=? AND lease_sha256=?",
                         (lease.get("operation_id"), sha256_bytes(encoded.encode()))).fetchone()
        return row is not None and row["lease_json"] == encoded

    def _engine_lease_details(self, db, peer_uid, lease, *, require_latest=False):
        current = db.execute("SELECT lease_json,status FROM local_authority_operations WHERE operation_id=?",
                             (lease.get("operation_id"),)).fetchone()
        if current is None or current["status"] != "held":
            raise AuthorityError("The engine operation is not held.")
        if not self._engine_lease_matches(db, json.loads(current["lease_json"]), lease):
            raise AuthorityError("The engine lease version is unknown.")
        if require_latest and json.loads(current["lease_json"]) != dict(lease):
            raise AuthorityError("Engine renewal needs the latest lease.")
        if not _signed_object_valid(self.signer, lease):
            raise AuthorityError("The engine lease signature is invalid.")
        if time.time() >= lease["expires_at"]:
            raise AuthorityError("The engine lease expired.")
        if (lease.get("operation_kind") != "retrieval_engine_run"
                or (isinstance(peer_uid, _KeyPeer) and lease.get("principal_id") != _principal_id(peer_uid))):
            raise AuthorityError("The engine lease belongs to another principal.")
        row = db.execute("SELECT receipt_json FROM local_authority_receipts WHERE receipt_id=?",
                         (lease.get("receipt_id"),)).fetchone()
        if row is None:
            raise AuthorityError("The engine run receipt is unavailable.")
        run = json.loads(row["receipt_json"])
        target = run["target"]
        self._verified_receipt(db, peer_uid, run, {**target, "operation_sha256": run["operation_sha256"]},
                               "read", run["operation_id"])
        dependencies = []
        for dep in db.execute("SELECT r.receipt_json FROM local_authority_operation_dependencies d "
                "JOIN local_authority_receipts r ON r.receipt_id=d.receipt_id WHERE d.operation_id=? ORDER BY d.receipt_id",
                (lease["operation_id"],)):
            item = json.loads(dep["receipt_json"])
            self._verified_receipt(db, peer_uid, item, {**item["target"], "operation_sha256": item["operation_sha256"]},
                                   "read", item["operation_id"])
            dependencies.append(item)
        qualifications = [item for item in dependencies if item.get("action") == "retrieval_engine_qualification"]
        launches = [item for item in dependencies if item.get("action") == "retrieval_engine_launch"]
        profiles = [item for item in dependencies if item.get("action") == "retrieval_profile_admission"]
        dependency_ids = [item.get("receipt_id") for item in dependencies]
        dependency_sha = sha256_bytes(b"spec-relay/index-receipt-dependencies/v1\0" + canonical_json(dependency_ids))
        if (len(qualifications) != 1 or len(launches) != 1 or len(profiles) != 1
                or not _is_sha(target.get("retrieval_profile_sha256"))
                or profiles[0].get("target", {}).get("profile_sha256") != target["retrieval_profile_sha256"]
                or tuple(profiles[0].get("scope", ())) != ("retrieval:profile:" + target["retrieval_profile_sha256"],)
                or not _is_sha(target.get("engine_spec_sha256"))
                or not _text(target.get("engine_run_id")) or len(target["engine_run_id"]) > 128
                or not re.fullmatch(r"[A-Za-z0-9._:-]+", target["engine_run_id"])
                or type(target.get("restart_limit")) is not int or not 1 <= target["restart_limit"] <= 8
                or tuple(target.get("scope", ())) != ("retrieval:engine:" + target["engine_spec_sha256"],)
                or any(not _text(item) for item in dependency_ids)
                or dependency_ids != sorted(set(dependency_ids))
                or dependency_sha != lease.get("dependency_receipts_sha256")
                or dependency_sha != target.get("dependency_receipts_sha256")
                or any(item.get("target", {}).get("engine_spec_sha256") != target.get("engine_spec_sha256")
                       or item.get("target", {}).get("qualification_status") != "passed" for item in qualifications + launches)
                or launches[0].get("target", {}).get("qualification_receipt_id") != qualifications[0].get("receipt_id")
                or launches[0].get("target", {}).get("qualification_report_sha256")
                   != qualifications[0].get("target", {}).get("qualification_report_sha256")):
            raise AuthorityError("The engine lease has invalid dependencies.")

        return run, target, qualifications[0], launches[0], profiles[0]

    def _native_engine_check(self, peer_uid, payload):
        lease, challenge = payload.get("lease"), payload.get("challenge")
        if set(payload) != {"lease", "challenge"} or not isinstance(lease, Mapping) or not _is_sha(challenge):
            raise AuthorityError("Native engine checks need one exact lease and challenge.")
        if lease.get("operation_kind") != "retrieval_engine_run":
            raise AuthorityError("The engine lease is not current.")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            run, target, qualification, launch, profile = self._engine_lease_details(db, peer_uid, lease)
            start = db.execute("SELECT * FROM local_authority_engine_starts WHERE engine_run_id=?",
                               (target["engine_run_id"],)).fetchone()
            claimed = (start is not None and start["engine_spec_sha256"] == target["engine_spec_sha256"]
                and start["retrieval_profile_sha256"] == target["retrieval_profile_sha256"]
                and start["operation_id"] == lease["operation_id"] and start["lease_id"] == lease["lease_id"]
                and start["supervisor_generation"] == target["supervisor_generation"]
                and start["restart_limit"] == target["restart_limit"])
            return {"challenge": challenge, "engine_spec_sha256": target["engine_spec_sha256"],
                    "engine_run_id": target["engine_run_id"], "restart_limit": target["restart_limit"],
                    "claimed": claimed,
                    "supervisor_generation": target["supervisor_generation"], "lease_id": lease["lease_id"],
                    "retrieval_profile_sha256": target["retrieval_profile_sha256"],
                    "qualification_report_sha256": qualification["target"]["qualification_report_sha256"],
                    "qualification_receipt_id": qualification["receipt_id"],
                    "launch_receipt_id": launch["receipt_id"], "operation_id": lease["operation_id"],
                    "expires_unix_ms": int(lease["expires_at"] * 1000)}

    def _claim_engine_start(self, peer_uid, payload):
        lease, challenge = payload.get("lease"), payload.get("challenge")
        if set(payload) != {"lease", "challenge"} or not isinstance(lease, Mapping) or not _is_sha(challenge):
            raise AuthorityError("Engine startup needs one exact lease and challenge.")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            run, target, qualification, launch, profile = self._engine_lease_details(db, peer_uid, lease)
            if target["supervisor_generation"] != 1:
                raise AuthorityError("Engine restart is closed until the previous process exit is verified.")
            if db.execute("SELECT 1 FROM local_authority_engine_starts WHERE engine_run_id=? OR engine_spec_sha256=?",
                          (target["engine_run_id"], target["engine_spec_sha256"])).fetchone() is not None:
                raise AuthorityError("This engine run or specification already consumed its start.")
            db.execute("INSERT INTO local_authority_engine_starts VALUES (?,?,?,?,?,?,?,?)",
                (target["engine_run_id"], target["engine_spec_sha256"], target["retrieval_profile_sha256"],
                 lease["operation_id"], lease["lease_id"], target["supervisor_generation"],
                 target["restart_limit"], time.time()))
            db.commit()
        return self._native_engine_check(peer_uid, payload)

    def _renew_engine_lease(self, peer_uid, payload):
        lease = payload.get("lease")
        if set(payload) != {"lease"} or not isinstance(lease, Mapping) or lease.get("operation_kind") != "retrieval_engine_run":
            raise AuthorityError("Engine renewal needs one exact engine lease.")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            run, target, qualification, launch, profile = self._engine_lease_details(db, peer_uid, lease, require_latest=True)
            if isinstance(peer_uid, _KeyPeer) and lease.get("principal_id") != _principal_id(peer_uid):
                raise AuthorityError("The engine lease belongs to another principal.")
            expires = min(time.time() + 30, run["expires_at"], qualification["expires_at"], launch["expires_at"], profile["expires_at"])
            if expires <= lease["expires_at"] + 1:
                raise AuthorityError("The engine lease cannot be extended yet.")
            count = db.execute("SELECT COUNT(*) FROM local_authority_engine_lease_versions WHERE operation_id=?",
                               (lease["operation_id"],)).fetchone()[0]
            if count >= 128:
                raise AuthorityError("The engine lease renewal limit is exhausted.")
            encoded = canonical_json(dict(lease)).decode()
            db.execute("INSERT INTO local_authority_engine_lease_versions VALUES (?,?,?)",
                       (lease["operation_id"], sha256_bytes(encoded.encode()), encoded))
            renewed = {key: value for key, value in lease.items() if key != "signature"}
            renewed["expires_at"] = expires
            _sign_object(self.signer, renewed)
            db.execute("UPDATE local_authority_operations SET lease_json=?,updated_at=? WHERE operation_id=?",
                       (canonical_json(renewed).decode(), time.time(), lease["operation_id"]))
            db.commit()
            return renewed

    def _release_operation(self, peer_uid, payload):
        if set(payload) != {"lease", "status", "event_sha256"}:
            raise AuthorityError("Operation release has invalid fields.")
        lease, status, event_sha = payload["lease"], payload["status"], payload["event_sha256"]
        if (not isinstance(lease, Mapping) or status not in {"committed", "aborted", "released"}
                or (status == "committed" and not _is_sha(event_sha))
                or (status in {"aborted", "released"} and event_sha is not None)
                or (status == "released" and lease.get("operation_kind") not in {"profile_artifact_read", "profile_artifact_write", "retrieval_query_read", "retrieval_engine_run", "context_observed_read", "host_event_request", "host_history_disclosure"})):
            raise AuthorityError("Operation release needs an exact durable outcome.")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM local_authority_operations WHERE operation_id=?",
                             (lease.get("operation_id"),)).fetchone()
            if row is None or not self._engine_lease_matches(db, json.loads(row["lease_json"]), lease) or not _signed_object_valid(self.signer, lease):
                raise AuthorityError("Operation release does not name the saved lease.")
            if lease.get("host_principal_id") is not None:
                if not isinstance(peer_uid, _KeyPeer) or lease.get("host_principal_id") != _principal_id(peer_uid):
                    raise AuthorityError("The operation lease belongs to another principal.")
                request = db.execute("SELECT status FROM local_authority_operations WHERE operation_id=?",
                                     (lease.get("host_request_operation_id"),)).fetchone()
                if request is None or request["status"] != "held":
                    raise AuthorityError("The host event request lease is no longer held.")
            elif isinstance(peer_uid, _KeyPeer) and lease.get("principal_id") != _principal_id(peer_uid):
                raise AuthorityError("The operation lease belongs to another principal.")
            if row["status"] != "held" and (row["status"], row["event_sha256"]) != (status, event_sha):
                raise AuthorityError("Operation lease already has another outcome.")
            db.execute("UPDATE local_authority_operations SET status=?,event_sha256=?,updated_at=? WHERE operation_id=?",
                       (status, event_sha, time.time(), lease["operation_id"]))
            if lease.get("operation_kind") == "context_observed_read":
                db.execute("DELETE FROM local_authority_observed_reads WHERE operation_id=?", (lease["operation_id"],))
            db.commit()
        return {"released": True}

    def _recover_host_event_operation(self, peer_uid, payload):
        if (set(payload) != {"operation_id", "host_request_token", "event_request"}
                or not isinstance(payload.get("event_request"), Mapping)):
            raise AuthorityError("Host event recovery needs an exact request.")
        event = payload["event_request"]
        receipt = event.get("receipt")
        if not isinstance(receipt, Mapping) or not isinstance(event.get("target"), Mapping):
            raise AuthorityError("Host event recovery needs its signed receipt and target.")
        expected = {**event["target"], "operation_sha256": receipt.get("operation_sha256")}
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._verify_host_event_write(db, peer_uid, payload["host_request_token"], event,
                                          receipt, expected, payload["operation_id"])
            db.commit()
        return self._recover_operation(peer_uid, {"operation_id": payload["operation_id"]}, allow_host=True)

    def _recover_operation(self, peer_uid, payload, allow_host=False):
        if set(payload) != {"operation_id"} or not _text(payload["operation_id"]):
            raise AuthorityError("Operation recovery needs one operation ID.")
        with self._connect() as db:
            row = db.execute("SELECT lease_json,status,event_sha256 FROM local_authority_operations WHERE operation_id=?",
                             (payload["operation_id"],)).fetchone()
        if row is None:
            return {"status": "not_admitted", "lease": None, "event_sha256": None}
        lease = json.loads(row["lease_json"])
        if not _signed_object_valid(self.signer, lease):
            raise AuthorityError("Saved operation lease signature is invalid.")
        if lease.get("host_principal_id") is not None:
            if not (allow_host and isinstance(peer_uid, _KeyPeer)
                    and lease.get("host_principal_id") == _principal_id(peer_uid)):
                raise AuthorityError("The operation lease belongs to another principal.")
        elif isinstance(peer_uid, _KeyPeer) and lease.get("principal_id") != _principal_id(peer_uid):
            raise AuthorityError("The operation lease belongs to another principal.")
        return {"status": row["status"], "lease": lease, "event_sha256": row["event_sha256"]}

    def _admit_host_event(self, peer_uid, payload):
        fields = {"receipt", "expected", "permission", "operation_id", "host_request_token", "event_request"}
        if set(payload) != fields or payload.get("permission") != "write":
            raise AuthorityError("Host event admission needs an exact write request.")
        base = {key: payload[key] for key in ("receipt", "expected", "permission", "operation_id")}
        return self._admit_current(peer_uid, base, host_event=(payload["host_request_token"], payload["event_request"]))

    def _admit_current(self, peer_uid, payload, host_event=None):
        receipt, expected = payload.get("receipt"), payload.get("expected")
        permission, operation_id = payload.get("permission"), payload.get("operation_id")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            principal = (self._verified_receipt(db, peer_uid, receipt, expected, permission, operation_id)
                         if host_event is None else
                         self._verify_host_event_write(db, peer_uid, *host_event, receipt, expected, operation_id))
            if permission == "write":
                if expected.get("action") != "planning_freeze":
                    lease_row = db.execute(
                        "SELECT * FROM local_authority_operations WHERE operation_id=?", (operation_id,),
                    ).fetchone()
                    if (lease_row is None or lease_row["status"] != "held"
                            or lease_row["receipt_id"] != receipt["receipt_id"]
                            or lease_row["operation_sha256"] != receipt["operation_sha256"]
                            or lease_row["target_sha256"] != _target_sha(receipt["target"])):
                        raise AuthorityError("A write needs its exact held whole-operation lease.")
                    lease = json.loads(lease_row["lease_json"])
                    if not _signed_object_valid(self.signer, lease) or time.time() >= lease["expires_at"]:
                        raise AuthorityError("The operation lease is invalid or expired.")
                    if (host_event is not None and (lease.get("host_principal_id") != _principal_id(peer_uid)
                            or lease.get("host_request_operation_id") != host_event[0].get("operation_id"))):
                        raise AuthorityError("The operation lease belongs to another host event request.")
                else:
                    self._require_held_freeze(db, receipt, operation_id)
            target_sha = _target_sha(expected)
            table = "local_authority_admissions" if permission == "write" else "local_authority_read_admissions"
            prior = db.execute("SELECT admission_json,request_sha256,receipt_id,expires_at "
                               f"FROM {table} WHERE operation_id=?", (operation_id,)).fetchone()
            if prior is not None:
                if (prior["receipt_id"] != receipt["receipt_id"]
                        or prior["request_sha256"] != target_sha):
                    raise AuthorityError("Authority operation ID already binds another admission.")
                if time.time() >= prior["expires_at"]:
                    raise AuthorityError("The exact authority admission lease has expired.")
                admission = json.loads(prior["admission_json"])
                _verify_signed_object(self.signer, admission)
                db.commit()
                return admission
            admission = _make_current_admission(receipt, expected, permission, operation_id, principal)
            _sign_object(self.signer, admission)
            db.execute(f"INSERT INTO {table} VALUES (?,?,?,?,?,?)",
                       (admission["lease_id"], receipt["receipt_id"], operation_id,
                        admission["exact_target_sha256"], admission["expires_at"],
                        canonical_json(admission).decode()))
            self._append_audit(db, operation_id, peer_uid,
                               "authority_admit" if permission == "write" else "authority_read_admit",
                               admission["exact_target_sha256"], {"lease_id": admission["lease_id"]})
            db.commit()
        return admission

    def _verified_receipt(self, db, peer_uid, receipt, expected, permission, operation_id):
        _verify_receipt(self.signer, receipt)
        expected_target = ({key: value for key, value in expected.items() if key != "operation_sha256"}
                           if isinstance(expected, Mapping) else None)
        if (not isinstance(expected, Mapping) or receipt.get("target") != expected_target
                or receipt.get("operation_id") != operation_id
                or (permission == "write" and receipt.get("operation_sha256") != expected.get("operation_sha256"))
                or ("operation_sha256" in expected and receipt.get("operation_sha256") != expected["operation_sha256"])
                or permission not in {"read", "write"}):
            raise AuthorityError("The signed receipt does not bind this exact target and operation.")
        row = db.execute("SELECT receipt_json,operation_id,operation_sha256,target_sha256,revoked_at "
                         "FROM local_authority_receipts WHERE receipt_id=?",
                         (receipt["receipt_id"],)).fetchone()
        _require_stored_receipt(row, receipt)
        policy = self._read_active_policy(db, peer_uid, receipt["action"], tuple(receipt["scope"]))
        _require_policy_target(policy, expected)
        if not _receipt_matches_policy(receipt, policy):
            raise AuthorityError("The signed receipt does not match current host delegation.")
        actor = self._receipt_principal(receipt, policy)
        if permission == "write" and actor != _principal_id(peer_uid):
            raise AuthorityError("A principal cannot write with another principal's receipt.")
        return {"principal_id": actor, "issuer": policy["issuer"],
                "policy": policy}

    def _admit_historical_read(self, peer_uid, payload):
        expected, operation_id = payload.get("expected"), payload.get("operation_id")
        if not isinstance(expected, Mapping) or not _text(operation_id):
            raise AuthorityError("Historical read needs an exact target and operation ID.")
        target_sha = _target_sha(expected)
        result_sha = sha256_bytes(canonical_json(payload.get("historical_result")))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            policy = self._read_active_policy(db, peer_uid, expected.get("action"), tuple(expected.get("scope", ())))
            _require_policy_target(policy, expected)
            prior = db.execute("SELECT * FROM local_authority_historical_admissions WHERE operation_id=?",
                               (operation_id,)).fetchone()
            if prior is None:
                prior = db.execute("SELECT * FROM local_authority_admissions WHERE operation_id=? AND receipt_id=?",
                                   (operation_id, "historical-read:" + operation_id)).fetchone()
            if prior is not None:
                saved = json.loads(prior["admission_json"])
                audit_row = db.execute("SELECT signed_audit_json FROM local_authority_audit WHERE audit_id=?",
                                       ("authority_historical_read:" + operation_id,)).fetchone()
                audit = json.loads(audit_row["signed_audit_json"]) if audit_row else {}
                if (prior["receipt_id"] != "historical-read:" + operation_id
                        or prior["request_sha256"] != target_sha
                        or audit.get("target_sha256") != target_sha
                        or audit.get("result", {}).get("historical_result_sha256") != result_sha):
                    raise AuthorityError("Historical read operation ID already binds another result.")
                _verify_signed_object(self.signer, saved)
                db.commit()
                return saved
            actor = _principal_id(peer_uid)
            if self.principal_grants:
                original = db.execute("SELECT receipt_json FROM local_authority_receipts WHERE operation_id=?", (operation_id,)).fetchone()
                if original is None:
                    raise AuthorityError("The historical receipt is unavailable.")
                saved_receipt = json.loads(original["receipt_json"])
                _verify_receipt(self.signer, saved_receipt)
                actor = self._receipt_principal(saved_receipt, policy)
                historical = payload.get("historical_result")
                if (not isinstance(historical, Mapping) or historical.get("principal_id") != actor
                        or historical.get("receipt_id") != saved_receipt.get("receipt_id")):
                    raise AuthorityError("Historical evidence names another principal or receipt.")
            principal = {"principal_id": actor, "issuer": policy["issuer"]}
            admission = _make_current_admission(
                {"receipt_id": "historical-read:" + operation_id,
                 "delegation_id": policy["delegation_id"],
                 "delegation_version": policy["delegation_version"]},
                expected, "read", operation_id, principal,
            )
            _sign_object(self.signer, admission)
            db.execute("INSERT INTO local_authority_historical_admissions VALUES (?,?,?,?,?,?)",
                       (admission["lease_id"], admission["receipt_id"], operation_id,
                        target_sha, admission["expires_at"], canonical_json(admission).decode()))
            self._append_audit(db, operation_id, peer_uid, "authority_historical_read",
                               admission["exact_target_sha256"],
                               {"lease_id": admission["lease_id"],
                                "historical_result_sha256": sha256_bytes(canonical_json(payload.get("historical_result")))})
            db.commit()
        return admission

    def _approve_freeze(self, peer_uid, payload):
        from .authority import PlanningFreezeApprovalRequest
        request = _freeze_request(payload.get("request"))
        mapping = request.to_mapping()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            policy = self._read_active_policy(db, peer_uid, "planning_freeze", request.scope)
            if (request.policy_sha256 != policy["policy_sha256"]
                    or request.final_delegation_id != policy["delegation_id"]
                    or request.final_delegation_version != policy["delegation_version"]):
                raise AuthorityError("Planning freeze request differs from the exact current delegation.")
            prior = db.execute("SELECT request_sha256,approval_json FROM local_authority_prepared WHERE operation_id=?",
                               (request.operation_id,)).fetchone()
            if prior is not None:
                if prior["request_sha256"] != request.request_sha256:
                    raise AuthorityError("Operation ID already binds another planning freeze request.")
                saved = json.loads(prior["approval_json"])
                if isinstance(peer_uid, _KeyPeer) and saved.get("authenticated_actor_id") != _principal_id(peer_uid):
                    raise AuthorityError("The freeze approval belongs to another principal.")
                return saved
            actor = _principal_id(peer_uid)
            record = CanonicalRecord(
                "freeze-approval-content:" + request.operation_id, 1,
                "freeze_approval_content", 1,
                {"approval_request": mapping, "authenticated_actor_id": actor,
                 "authenticated_issuer": policy["issuer"]},
            )
            prepared_mapping = {
                "request_sha256": request.request_sha256,
                "approval_content_record": _record_mapping(record),
                "authenticated_actor_id": actor, "authenticated_issuer": policy["issuer"],
            }
            proof = {"version": 1, "kind": "planning_freeze_approval",
                     "request_sha256": request.request_sha256,
                     "approval_content_sha256": record.content_sha256,
                     "principal_id": actor, "issuer": policy["issuer"]}
            _sign_object(self.signer, proof)
            prepared_mapping["signed_approval_proof"] = proof
            encoded = canonical_json(prepared_mapping).decode()
            db.execute("INSERT INTO local_authority_prepared VALUES (?,?,?,?)",
                       (request.operation_id, request.request_sha256, encoded, time.time()))
            self._append_audit(db, request.operation_id, peer_uid, "planning_freeze_approval",
                               request.request_sha256, {"approval_content_sha256": record.content_sha256})
            db.commit()
        return prepared_mapping

    def _verify_approval_rpc(self, peer_uid, payload):
        prepared = payload.get("prepared")
        if not isinstance(prepared, Mapping):
            return False
        proof = prepared.get("signed_approval_proof")
        _verify_signed_object(self.signer, proof)
        with self._connect() as db:
            row = db.execute("SELECT request_sha256,approval_json FROM local_authority_prepared "
                             "WHERE operation_id=?",
                             (prepared.get("approval_content_record", {}).get("id", "").removeprefix(
                                 "freeze-approval-content:"),)).fetchone()
        return bool(row and row["request_sha256"] == prepared.get("request_sha256")
                    and json.loads(row["approval_json"]) == dict(prepared)
                    and proof.get("approval_content_sha256")
                    == prepared["approval_content_record"].get("content_sha256"))

    def _issue_freeze_receipt(self, peer_uid, payload):
        prepared = payload.get("prepared")
        expected, operation_id, operation_sha = (payload.get("expected"), payload.get("operation_id"),
                                                  payload.get("operation_sha256"))
        if not self._verify_approval_rpc(peer_uid, {"prepared": prepared}):
            raise AuthorityError("Final freeze receipt needs the exact saved host approval.")
        if isinstance(peer_uid, _KeyPeer) and prepared.get("authenticated_actor_id") != _principal_id(peer_uid):
            raise AuthorityError("The freeze approval belongs to another principal.")
        approval_request = prepared["approval_content_record"]["body"]["approval_request"]
        if (not isinstance(expected, Mapping) or operation_id != approval_request["operation_id"]
                or not _is_sha(operation_sha) or expected.get("action") != "planning_freeze"
                or context_identity_sha256("authority_target", dict(expected))
                != approval_request["authority_target_sha256"]
                or expected.get("target_record_ref") != approval_request["target_ref"]
                or expected.get("policy_sha256") != approval_request["policy_sha256"]
                or expected.get("report_set_sha256") != approval_request["report_set_sha256"]
                or expected.get("graph_binding_sha256") != approval_request["graph_sha256"]
                or expected.get("prior_manifest_sha256") != approval_request["manifest_sha256"]
                or expected.get("delegation_id") != approval_request["final_delegation_id"]
                or expected.get("delegation_version") != approval_request["final_delegation_version"]
                or tuple(expected.get("scope", ())) != tuple(approval_request["scope"])):
            raise AuthorityError("Final freeze receipt does not match its exact prepared approval.")
        with self._connect() as db:
            policy = self._read_active_policy(db, peer_uid, "planning_freeze", tuple(expected["scope"]))
            _require_policy_target(policy, expected)
        return self._issue_receipt(peer_uid, {
            "expected": dict(expected), "operation_id": operation_id,
            "operation_sha256": operation_sha,
        })

    def _admit_freeze(self, peer_uid, payload):
        prepared_map = payload.get("prepared")
        receipt = payload.get("receipt")
        operation = payload.get("operation")
        dependencies = payload.get("dependencies")
        prepared = _prepared_from_mapping(prepared_map)
        if (not isinstance(operation, Mapping) or not isinstance(dependencies, list)
                or operation.get("operation_id") != receipt.get("operation_id")
                or operation.get("operation_sha256") != receipt.get("operation_sha256")
                or operation.get("target") != receipt.get("target")):
            raise AuthorityError("Freeze lease request does not bind the final receipt and operation.")
        _verify_receipt(self.signer, receipt)
        approval_request = prepared.approval_content_record.body["approval_request"]
        dependency_sha = context_identity_sha256("freeze_dependencies", {"dependencies": dependencies})
        if prepared.request_sha256 != approval_request.get("request_sha256", prepared.request_sha256):
            raise AuthorityError("Freeze lease request differs from its approved operation identity.")
        if dependency_sha != approval_request["dependencies_sha256"]:
            raise AuthorityError("Freeze lease request differs from its approved dependency digest.")
        if canonical_json(dependencies) != canonical_json(approval_request["source_inventory"]):
            raise AuthorityError("Freeze lease request does not bind the complete exact source dependency set.")
        if not self._verify_approval_rpc(peer_uid, {"prepared": prepared_map}):
            raise AuthorityError("Freeze lease request has no current verified host approval.")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._verified_receipt(
                db, peer_uid, receipt,
                {**receipt["target"], "operation_sha256": operation["operation_sha256"]},
                "write", operation["operation_id"],
            )
            for dependency in dependencies:
                row = db.execute("SELECT receipt_json,revoked_at FROM local_authority_receipts WHERE receipt_id=?",
                                 (dependency["receipt_id"],)).fetchone()
                if row is None or row["revoked_at"] is not None:
                    raise AuthorityError("A freeze source approval is absent or revoked in the host ledger.")
                source_receipt = json.loads(row["receipt_json"])
                _verify_receipt(self.signer, source_receipt)
                if (source_receipt["delegation_id"] != dependency["delegation_id"]
                        or source_receipt["delegation_version"] != dependency["delegation_version"]
                        or source_receipt["operation_id"] != dependency["grant_id"]
                        or source_receipt["target"].get("target_record_ref") != dependency["source_ref"]
                        or source_receipt["target"].get("action") != "source_approval"
                        or source_receipt["scope"] != ["source:approve"]):
                    raise AuthorityError("A source receipt differs from its exact frozen dependency.")
                self._read_active_policy(db, peer_uid, "source_approval", ("source:approve",))
            prior = db.execute("SELECT * FROM local_authority_freezes WHERE operation_id=?",
                               (operation["operation_id"],)).fetchone()
            if prior is not None:
                if (prior["request_sha256"] != prepared.request_sha256
                        or prior["operation_sha256"] != operation["operation_sha256"]
                        or prior["dependency_set_sha256"] != dependency_sha
                        or prior["receipt_id"] != receipt["receipt_id"]):
                    raise AuthorityError("Operation ID already binds a different freeze operation.")
                db.commit()
                return json.loads(prior["lease_json"])
            lease = _make_freeze_lease(
                prepared, receipt, operation, dependencies, dependency_sha,
                self.freeze_lease_ttl_seconds,
            )
            lease_map = _lease_mapping(lease)
            _sign_object(self.signer, lease_map)
            db.execute(
                "INSERT INTO local_authority_freezes VALUES (?,?,?,?,?,?,?,'held',NULL,NULL,?)",
                (operation["operation_id"], prepared.request_sha256, operation["operation_sha256"],
                 receipt["receipt_id"], dependency_sha, canonical_json(dependencies).decode(),
                 canonical_json(lease_map).decode(), time.time()),
            )
            self._append_audit(db, operation["operation_id"], peer_uid, "planning_freeze_admitted",
                               prepared.request_sha256, {"lease_id": lease.lease_id})
            db.commit()
        return lease_map

    def _check_freeze_lease(self, peer_uid, payload):
        lease = payload.get("lease")
        lease_id = lease.get("lease_id") if isinstance(lease, Mapping) else None
        with self._connect() as db:
            row = db.execute("SELECT status,lease_json FROM local_authority_freezes WHERE operation_id=?",
                             (lease.get("operation_id"),)).fetchone()
            if row is None or row["status"] != "held":
                return False
            saved = json.loads(row["lease_json"])
        if isinstance(peer_uid, _KeyPeer) and saved.get("principal_id") != _principal_id(peer_uid):
            raise AuthorityError("The freeze lease belongs to another principal.")
        return (saved.get("lease_id") == lease_id
                and {key: value for key, value in saved.items() if key != "signature"} == dict(lease)
                and _signed_object_valid(self.signer, saved)
                and _finite_number(saved.get("expires_at"))
                and time.time() < saved["expires_at"])

    def _release_freeze_lease(self, peer_uid, payload):
        lease, outcome = payload.get("lease"), payload.get("outcome")
        if not isinstance(lease, Mapping) or not isinstance(outcome, Mapping):
            raise AuthorityError("Freeze lease release needs an exact lease outcome.")
        if (outcome.get("operation_id") != lease.get("operation_id")
                or outcome.get("request_sha256") != lease.get("request_sha256")
                or outcome.get("status") not in {"committed", "aborted"}
                or (outcome.get("status") == "committed" and not _is_sha(outcome.get("event_sha256")))
                or (outcome.get("status") == "aborted" and outcome.get("event_sha256") is not None)):
            raise AuthorityError("Freeze lease outcome does not match the exact admitted operation.")
        outcome_payload = dict(outcome)
        _sign_object(self.signer, outcome_payload)
        outcome_sha = sha256_bytes(canonical_json(outcome_payload))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM local_authority_freezes WHERE operation_id=?",
                             (lease["operation_id"],)).fetchone()
            saved_lease = json.loads(row["lease_json"]) if row is not None else None
            if (row is None or not isinstance(saved_lease, Mapping)
                    or any(saved_lease.get(key) != value for key, value in lease.items())):
                raise AuthorityError("Freeze release does not name the saved lease.")
            if isinstance(peer_uid, _KeyPeer) and saved_lease.get("principal_id") != _principal_id(peer_uid):
                raise AuthorityError("The freeze lease belongs to another principal.")
            if row["status"] != "held":
                if (row["status"] != outcome["status"] or row["event_sha256"] != outcome.get("event_sha256")
                        or row["outcome_sha256"] != outcome_sha):
                    raise AuthorityError("Freeze lease already has another durable outcome.")
                db.commit()
                return {"released": True, "replayed": True}
            db.execute("UPDATE local_authority_freezes SET status=?,event_sha256=?,outcome_sha256=?,updated_at=? "
                       "WHERE operation_id=?",
                       (outcome["status"], outcome.get("event_sha256"), outcome_sha,
                        time.time(), lease["operation_id"]))
            self._append_audit(db, "release:" + lease["operation_id"], peer_uid,
                               "planning_freeze_release", lease["request_sha256"],
                               {"status": outcome["status"], "outcome_sha256": outcome_sha})
            db.commit()
        return {"released": True, "replayed": False}

    def _recover_freeze(self, peer_uid, payload):
        operation_id, request_sha = payload.get("operation_id"), payload.get("request_sha256")
        with self._connect() as db:
            row = db.execute("SELECT * FROM local_authority_freezes WHERE operation_id=?",
                             (operation_id,)).fetchone()
        if row is None:
            return {"status": "not_admitted_aborted", "operation_id": operation_id,
                    "request_sha256": request_sha, "lease": None,
                    "committed_event_sha256": None, "outcome_sha256": None}
        if isinstance(peer_uid, _KeyPeer) and json.loads(row["lease_json"]).get("principal_id") != _principal_id(peer_uid):
            raise AuthorityError("The freeze lease belongs to another principal.")
        if row["request_sha256"] != request_sha:
            return {"status": "conflict", "operation_id": operation_id,
                    "request_sha256": row["request_sha256"], "lease": json.loads(row["lease_json"]),
                    "committed_event_sha256": None, "outcome_sha256": row["outcome_sha256"]}
        status = {"held": "held_same_fence", "committed": "committed", "aborted": "aborted"}[row["status"]]
        return {"status": status, "operation_id": operation_id, "request_sha256": request_sha,
                "lease": json.loads(row["lease_json"]),
                "committed_event_sha256": row["event_sha256"] if status == "committed" else None,
                "outcome_sha256": row["outcome_sha256"]}

    def _freeze_dependencies(self, peer_uid, payload):
        if set(payload) != {"operation_id", "receipt_id"} or not _text(payload["operation_id"]) or not _text(payload["receipt_id"]):
            raise AuthorityError("Freeze dependency read needs the exact operation and receipt.")
        with self._connect() as db:
            row = db.execute("SELECT * FROM local_authority_freezes WHERE operation_id=?",
                             (payload["operation_id"],)).fetchone()
        if row is None or row["status"] != "committed" or row["receipt_id"] != payload["receipt_id"]:
            raise AuthorityError("The host has no matching committed freeze lease.")
        with self._connect() as db:
            self._read_active_policy(db, peer_uid, "planning_freeze", ("planning:freeze",))
        lease = json.loads(row["lease_json"])
        dependencies = json.loads(row["dependencies_json"])
        if (not _signed_object_valid(self.signer, lease)
                or lease.get("operation_id") != payload["operation_id"]
                or not any(isinstance(ref, list) and len(ref) == 4
                           and ref[0] == row["receipt_id"] and ref[1] == payload["operation_id"]
                           for ref in lease.get("delegation_refs", ()))
                or lease.get("dependency_set_sha256") != row["dependency_set_sha256"]
                or context_identity_sha256("freeze_dependencies", {"dependencies": dependencies})
                   != row["dependency_set_sha256"]):
            raise AuthorityError("The saved freeze dependency proof is invalid.")
        return {"operation_id": payload["operation_id"], "receipt_id": row["receipt_id"],
                "dependency_set_sha256": row["dependency_set_sha256"], "dependencies": dependencies}

    def _revoke_receipt(self, peer_uid, payload):
        receipt_id, operation_id = payload.get("receipt_id"), payload.get("operation_id")
        if not _text(receipt_id) or not _text(operation_id):
            raise AuthorityError("Receipt revocation needs an exact receipt and operation ID.")
        scope = ("authority:revoke",)
        target = {"action": "authority_receipt_revoke", "scope": list(scope),
                  "receipt_id": receipt_id, "operation_id": operation_id}
        target_sha = _target_sha(target)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._expire_profile_artifact_reads(db)
            prior = db.execute("SELECT signed_audit_json FROM local_authority_audit WHERE audit_id=?",
                               ("authority_receipt_revoke:" + operation_id,)).fetchone()
            if prior is not None:
                saved = json.loads(prior["signed_audit_json"])
                _verify_signed_object(self.signer, saved)
                if (saved.get("action") != "authority_receipt_revoke"
                        or saved.get("operation_id") != operation_id
                        or saved.get("target_sha256") != target_sha
                        or not isinstance(saved.get("result"), Mapping)
                        or saved["result"].get("receipt_id") != receipt_id):
                    raise AuthorityError("Revocation operation ID already binds another receipt.")
                db.commit()
                return saved
            self._read_active_policy(db, peer_uid, "authority_receipt_revoke", scope)
            receipt = db.execute("SELECT receipt_json,revoked_at FROM local_authority_receipts WHERE receipt_id=?",
                                 (receipt_id,)).fetchone()
            if receipt is None:
                raise AuthorityError("The exact receipt is not present in the host ledger.")
            for active in db.execute("SELECT receipt_id,dependencies_json FROM local_authority_freezes WHERE status='held'"):
                if active["receipt_id"] == receipt_id or any(
                    item.get("receipt_id") == receipt_id for item in json.loads(active["dependencies_json"])
                ):
                    raise AuthorityError("A held whole-operation lease prevents receipt revocation.")
            if db.execute("SELECT 1 FROM local_authority_operations WHERE status='held' AND receipt_id=?",
                          (receipt_id,)).fetchone() is not None or db.execute(
                    "SELECT 1 FROM local_authority_operation_dependencies d JOIN local_authority_operations o "
                    "ON o.operation_id=d.operation_id WHERE o.status='held' AND d.receipt_id=? LIMIT 1",
                    (receipt_id,)).fetchone() is not None:
                raise AuthorityError("A held whole-operation lease prevents receipt revocation.")
            if receipt["revoked_at"] is None:
                db.execute("UPDATE local_authority_receipts SET revoked_at=? WHERE receipt_id=?",
                           (time.time(), receipt_id))
            audit = self._append_audit(db, operation_id, peer_uid, "authority_receipt_revoke",
                                       target_sha, {"receipt_id": receipt_id, "idempotent": True})
            db.commit()
        return audit

    def _revoke_delegation(self, peer_uid, payload):
        if set(payload) != {"operation_id", "policy_sha256", "delegation_id", "delegation_version"}:
            raise AuthorityError("Delegation revocation needs its exact policy identity and operation ID.")
        operation_id = payload.get("operation_id")
        policy_sha = payload.get("policy_sha256")
        delegation_id = payload.get("delegation_id")
        delegation_version = payload.get("delegation_version")
        if (not _text(operation_id) or not _is_sha(policy_sha) or not _text(delegation_id)
                or type(delegation_version) is not int or delegation_version < 1):
            raise AuthorityError("Delegation revocation identity is invalid.")
        scope = ("authority:revoke",)
        target = {"action": "authority_delegation_revoke", "scope": list(scope),
                  "policy_sha256": policy_sha, "delegation_id": delegation_id,
                  "delegation_version": delegation_version, "operation_id": operation_id}
        target_sha = _target_sha(target)
        audit_id = "authority_delegation_revoke:" + operation_id
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._expire_profile_artifact_reads(db)
            prior = db.execute("SELECT signed_audit_json FROM local_authority_audit WHERE audit_id=?",
                               (audit_id,)).fetchone()
            if prior is not None:
                saved = json.loads(prior["signed_audit_json"])
                if saved.get("target_sha256") != target_sha or not _signed_object_valid(self.signer, saved):
                    raise AuthorityError("Delegation revocation operation ID already binds another target.")
                db.commit()
                return saved
            policy = self._read_active_policy(db, peer_uid, "authority_delegation_revoke", scope)
            if (policy["policy_sha256"] != policy_sha or policy["delegation_id"] != delegation_id
                    or policy["delegation_version"] != delegation_version):
                raise AuthorityError("Delegation revocation differs from the exact active policy.")
            held = db.execute("SELECT 1 FROM local_authority_freezes WHERE status='held' LIMIT 1").fetchone()
            if held is not None or db.execute(
                    "SELECT 1 FROM local_authority_operations WHERE status='held' LIMIT 1").fetchone() is not None:
                raise AuthorityError("A held whole-operation lease prevents delegation revocation.")
            db.execute("UPDATE local_authority_policy SET active=0,revoked_at=?,revoked_by_uid=? "
                       "WHERE singleton=1 AND active=1", (time.time(), peer_uid))
            audit = self._append_audit(db, operation_id, peer_uid, "authority_delegation_revoke",
                                       target_sha, {"policy_sha256": policy_sha, "idempotent": True})
            db.commit()
        return audit

    def _expire_profile_artifact_reads(self, db):
        for row in db.execute("SELECT operation_id,lease_json FROM local_authority_operations WHERE status='held'"):
            lease = json.loads(row["lease_json"])
            if (lease.get("operation_kind") in {"profile_artifact_read", "profile_artifact_write", "retrieval_query_read", "retrieval_engine_run"}
                    and _signed_object_valid(self.signer, lease)
                    and _finite_number(lease.get("expires_at")) and lease["expires_at"] <= time.time()):
                db.execute("UPDATE local_authority_operations SET status='expired',updated_at=? WHERE operation_id=? AND status='held'",
                           (time.time(), row["operation_id"]))

    def _append_audit(self, db, operation_id, actor_uid, action, target_sha, result):
        body = {"version": 1, "operation_id": operation_id, "actor_uid": actor_uid,
                "action": action, "target_sha256": target_sha,
                "result_sha256": sha256_bytes(canonical_json(result)),
                "result": json_value(result), "created_at": time.time()}
        if isinstance(actor_uid, _KeyPeer):
            body["actor_principal_id"] = _principal_id(actor_uid)
        _sign_object(self.signer, body)
        encoded = canonical_json(body).decode()
        audit_id = action + ":" + operation_id
        db.execute("INSERT OR IGNORE INTO local_authority_audit "
                   "(audit_id,operation_id,actor_uid,action,target_sha256,result_sha256,signed_audit_json,created_at) "
                   "VALUES (?,?,?,?,?,?,?,?)",
                   (audit_id, operation_id, actor_uid, action, target_sha,
                    body["result_sha256"], encoded, body["created_at"]))
        row = db.execute("SELECT signed_audit_json FROM local_authority_audit WHERE audit_id=?",
                         (audit_id,)).fetchone()
        saved = json.loads(row["signed_audit_json"])
        if (saved.get("actor_uid") != actor_uid or saved.get("action") != action
                or saved.get("target_sha256") != target_sha
                or saved.get("result_sha256") != body["result_sha256"]
                or saved.get("actor_principal_id") != body.get("actor_principal_id")):
            raise AuthorityError("Audit operation ID already binds another exact action or result.")
        return saved


class UnixSocketPlanningFreezeProvider:
    """P0 provider client. It sends no identity claim through the socket."""

    def __init__(self, socket_path: str | Path, verifier: SignatureProvider, *, timeout: float = 5.0,
                 profile_artifact_receipts: Mapping | None = None, principal_grant=None, principal_signer=None,
                 socket_owner_uid=None, socket_gid=None):
        self.socket_path = Path(socket_path)
        self.verifier = verifier
        self.timeout = timeout
        self._verified_recoveries: set[int] = set()
        self._host_event_context = ContextVar("spec_relay_host_event_context", default=None)
        from .principal import PrincipalKeyGrantV1, principal_public_key_sha256
        from .cryptokit_signer import QualifiedCryptoKitEd25519Key
        if ((principal_grant is None) != (principal_signer is None)
                or (principal_grant is not None and (not isinstance(principal_grant, PrincipalKeyGrantV1)
                    or not isinstance(principal_signer, (OpenSSLEd25519Key, QualifiedCryptoKitEd25519Key))
                    or principal_signer.private_key_path is None
                    or principal_public_key_sha256(principal_signer.public_key_path) != principal_grant.key_sha256))):
            raise AuthorityError("The principal client needs its exact pinned signing key and grant.")
        self.principal_grant, self.principal_signer = principal_grant, principal_signer
        if ((socket_owner_uid is None) != (socket_gid is None)
                or (socket_owner_uid is not None and (type(socket_owner_uid) is not int or socket_owner_uid <= 0
                    or type(socket_gid) is not int or socket_gid < 0 or principal_grant is None))):
            raise AuthorityError("Cross-user authority needs an exact socket owner, group, and key principal.")
        self.socket_owner_uid, self.socket_gid = socket_owner_uid, socket_gid
        receipts = {} if profile_artifact_receipts is None else profile_artifact_receipts
        if not isinstance(receipts, Mapping) or len(receipts) > 4096:
            raise ValidationError("Artifact capabilities need a bounded receipt mapping.")
        self.profile_artifact_receipts = json_value(receipts)

    @contextmanager
    def host_event_write_context(self, token, event_request):
        """Bind one held host request to this thread's exact event commit."""
        if not isinstance(token, Mapping) or not isinstance(event_request, Mapping):
            raise AuthorityError("Host event writes need an exact authority token and request.")
        _verify_signed_object(self.verifier, token)
        if (self.principal_grant is None or token.get("principal_id") != self.principal_grant.principal_id
                or token.get("operation_kind") != "host_event_request"):
            raise AuthorityError("The host event token belongs to another host principal.")
        binding = (json_value(token), json_value(event_request))
        if self._host_event_context.get() is not None:
            raise AuthorityError("Nested host event write contexts are not permitted.")
        marker = self._host_event_context.set(binding)
        try:
            yield
        finally:
            self._host_event_context.reset(marker)

    def _event_context_for(self, operation_id):
        current = self._host_event_context.get()
        return current if current is not None and current[1].get("operation_id") == operation_id else None

    @contextmanager
    def admit_profile_artifact_access(self, request):
        from .storage import ProfileArtifactAdmissionV1
        digest = profile_artifact_access_sha256(request)
        capability = self.profile_artifact_receipts.get(digest)
        target = capability.get("target") if isinstance(capability, Mapping) else None
        required = {"action", "workflow_stream", "policy_sha256", "scope", "expected_parent_revision",
                    "expected_state_head_sha256", "delegation_id", "delegation_version", "artifact_access_sha256"}
        scope = "profile:artifact:" + digest
        grant_action = "profile_artifact_grant" if request.action == "read" else "profile_artifact_write_grant"
        if (not isinstance(target, Mapping) or set(target) != required
                or target.get("action") != grant_action or target.get("scope") != [scope]
                or target.get("artifact_access_sha256") != digest or target.get("policy_sha256") != request.policy_sha256
                or not _text(capability.get("receipt_id"))):
            raise AuthorityError("No exact signed host artifact capability is configured.")
        operation_kind = "profile_artifact_" + request.action
        operation_target = {**target, "action": operation_kind,
                            "artifact_capability_receipt_id": capability["receipt_id"]}
        operation_sha = sha256_bytes(b"spec-relay/profile-artifact-operation/v1\0" + canonical_json({
            "artifact_access_sha256": digest, "operation_id": request.operation_id,
            "artifact_capability_receipt_id": capability["receipt_id"],
        }))
        receipt = self.issue_authority_receipt(operation_target, operation_id=request.operation_id,
                                               operation_sha256=operation_sha)
        lease = self.acquire_index_lease(receipt, {**operation_target, "operation_sha256": operation_sha},
                                         operation_id=request.operation_id, dependencies=[capability])
        try:
            if (lease.get("operation_kind") != operation_kind
                    or lease.get("operation_id") != request.operation_id
                    or lease.get("receipt_id") != receipt.get("receipt_id")
                    or lease.get("operation_sha256") != operation_sha
                    or lease.get("target_sha256") != _target_sha(operation_target)
                    or not self.check_operation_lease(lease)):
                raise AuthorityError("The host did not hold the exact artifact read lease.")
            yield ProfileArtifactAdmissionV1(request, lease["lease_id"], lease["expires_at"], "through_operation")
            if not self.check_operation_lease(lease):
                raise AuthorityError("The artifact read lease is no longer current.")
        finally:
            self.release_operation_lease(lease, status="released", event_sha256=None)

    def _call(self, command, payload):
        if not self.socket_path.exists() or not stat.S_ISSOCK(self.socket_path.stat().st_mode):
            raise AuthorityError("The trusted local authority socket is unavailable.")
        if self.socket_owner_uid is None:
            info = self.socket_path.stat()
            if stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.geteuid():
                raise AuthorityError("The local authority socket is not owner-restricted.")
        else:
            try:
                info, parent = self.socket_path.lstat(), self.socket_path.parent.lstat()
            except OSError as exc:
                raise AuthorityError("The local authority socket directory is unavailable.") from exc
            if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != self.socket_owner_uid
                    or info.st_gid != self.socket_gid or stat.S_IMODE(info.st_mode) != 0o660
                    or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != self.socket_owner_uid
                    or parent.st_gid != self.socket_gid or stat.S_IMODE(parent.st_mode) != 0o710):
                raise AuthorityError("The cross-user authority socket does not match its pinned owner and group.")
        request_id = uuid.uuid4().hex
        request_body = {"version": _PROTOCOL_VERSION, "request_id": request_id,
                        "command": command, "payload": payload}
        if self.principal_grant is not None:
            issued = time.time()
            signed = {**request_body, "key_sha256": self.principal_grant.key_sha256, "issued_at": issued}
            signature = base64.b64encode(self.principal_signer.sign(canonical_json(signed))).decode("ascii")
            request_body["principal_proof"] = {"key_sha256": self.principal_grant.key_sha256,
                                               "issued_at": issued, "signature": signature}
        request = canonical_json(request_body) + b"\n"
        if len(request) > _MAX_FRAME:
            raise AuthorityError("Authority request exceeds the frame limit.")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
                channel.settimeout(self.timeout)
                channel.connect(str(self.socket_path))
                channel.sendall(request)
                response_bytes = _read_frame(channel)
        except OSError as exc:
            raise AuthorityError("The trusted local authority service is unavailable.") from exc
        response = _decode_frame(response_bytes)
        signature = response.pop("signature", None)
        _verify_signed_mapping(self.verifier, response, signature)
        if response.get("version") != _PROTOCOL_VERSION or response.get("request_id") != request_id:
            raise AuthorityError("The local authority response does not match its request.")
        if "error" in response:
            raise AuthorityError(str(response["error"]))
        if set(response) != {"version", "request_id", "result"}:
            raise AuthorityError("The local authority response has an invalid schema.")
        return response["result"]

    def acquire_operation_lease(self, receipt, expected, *, operation_id):
        body = {"receipt": json_value(receipt), "expected": json_value(expected), "operation_id": operation_id}
        context = self._event_context_for(operation_id)
        if context is not None:
            body.update({"dependencies": [], "host_request_token": context[0], "event_request": context[1]})
        lease = self._call("host_event_operation.acquire" if context is not None else "operation.acquire", body)
        _verify_signed_object(self.verifier, lease)
        return lease

    def acquire_observed_read(self, kind, request, *, operation_id):
        lease = self._call("observed_read.acquire", {"kind": kind, "request": json_value(request),
                                                      "operation_id": operation_id})
        _verify_signed_object(self.verifier, lease)
        return lease

    def acquire_host_history_disclosure(self, *, run_id, history_sha256, receipts, operation, operation_id):
        lease = self._call("host_history_disclosure.acquire", {
            "run_id": run_id, "history_sha256": history_sha256, "receipts": list(receipts),
            "operation": operation, "operation_id": operation_id,
        })
        _verify_signed_object(self.verifier, lease)
        return lease

    def acquire_host_recipient_binding(self, *, run_id, history_sha256, receipts, identity_sha256,
                                       thread_id, operation_id, recipient_receipt, recipient_principal_id,
                                       recipient_issuer):
        """Fence supplied receipts. The host must verify the complete history independently."""
        lease = self._call("host_history_disclosure.acquire", {
            "run_id": run_id, "history_sha256": history_sha256, "receipts": list(receipts),
            "operation": "context_recipient.binding", "operation_id": operation_id,
            "identity_sha256": identity_sha256, "thread_id": thread_id,
            "recipient_receipt": json_value(recipient_receipt), "recipient_principal_id": recipient_principal_id,
            "recipient_issuer": recipient_issuer,
        })
        _verify_signed_object(self.verifier, lease)
        return lease

    def acquire_host_task_map_binding(self, *, run_id, map_stream, history_sha256, receipts, operation_id):
        """Fence committed map and genesis receipts selected by the trusted host."""
        lease = self._call("host_history_disclosure.acquire", {
            "run_id": run_id, "map_stream": map_stream, "history_sha256": history_sha256,
            "receipts": list(receipts), "operation": "context_task_map.binding", "operation_id": operation_id,
        })
        _verify_signed_object(self.verifier, lease)
        return lease

    def acquire_host_delivery_set_binding(self, *, run_id, delivery_stream, history_sha256, receipts,
                                          genesis_receipt, base, operation_id):
        """Fence committed page or source delivery receipts for one exact run history."""
        lease = self._call("host_history_disclosure.acquire", {
            "run_id": run_id, "delivery_stream": delivery_stream, "history_sha256": history_sha256,
            "receipts": list(receipts), "genesis_receipt": json_value(genesis_receipt),
            "base": json_value(base),
            "operation": "context_delivery_set.binding", "operation_id": operation_id,
        })
        _verify_signed_object(self.verifier, lease)
        return lease

    def receipt_revoked(self, receipt_id):
        result = self._call("receipt.status", {"receipt_id": receipt_id})
        if (not isinstance(result, Mapping) or set(result) != {"receipt_id", "revoked"}
                or result["receipt_id"] != receipt_id or type(result["revoked"]) is not bool):
            raise AuthorityError("The host receipt status response is invalid.")
        return result["revoked"]

    def acquire_host_event_request(self, *, peer_uid, principal_id, request_id, nonce, operation,
                                  payload_sha256, receipt, target, permission,
                                  receipt_operation_id, event_type, run_id):
        lease = self._call("host_event_request.acquire", {
            "peer_uid": peer_uid, "principal_id": principal_id, "request_id": request_id,
            "nonce": nonce,
            "operation": operation, "payload_sha256": payload_sha256,
            "receipt": json_value(receipt), "target": json_value(target),
            "permission": permission, "receipt_operation_id": receipt_operation_id,
            "event_type": event_type, "run_id": run_id,
        })
        _verify_signed_object(self.verifier, lease)
        return lease

    def acquire_index_lease(self, receipt, expected, *, operation_id, dependencies):
        body = {"receipt": json_value(receipt),
            "expected": json_value(expected), "operation_id": operation_id,
            "dependencies": json_value(dependencies)}
        context = self._event_context_for(operation_id)
        if context is not None:
            body.update({"host_request_token": context[0], "event_request": context[1]})
        lease = self._call("host_event_operation.acquire" if context is not None else "operation.acquire", body)
        _verify_signed_object(self.verifier, lease)
        return lease

    def renew_engine_lease(self, lease):
        result = self._call("engine.renew", {"lease": json_value(lease)})
        _verify_signed_object(self.verifier, result)
        return result

    def check_operation_lease(self, lease):
        _verify_signed_object(self.verifier, lease)
        return self._call("operation.check", {"lease": json_value(lease)}) is True

    def release_operation_lease(self, lease, *, status, event_sha256):
        _verify_signed_object(self.verifier, lease)
        return self._call("operation.release", {"lease": json_value(lease), "status": status,
                                                 "event_sha256": event_sha256})

    def verify_operation_recovery_receipt(self, receipt, lease):
        # Recovery checks the saved signed fence after normal admission expires.
        _verify_signed_object(self.verifier, receipt)
        _verify_signed_object(self.verifier, lease)
        if (receipt.get("receipt_id") != lease.get("receipt_id")
                or receipt.get("operation_id") != lease.get("operation_id")
                or receipt.get("operation_sha256") != lease.get("operation_sha256")
                or _target_sha(receipt.get("target")) != lease.get("target_sha256")):
            raise AuthorityError("Recovery receipt does not match the signed operation lease.")
        return VerifiedPrincipal(lease["principal_id"], lease["issuer"])

    def recover_operation_lease(self, operation_id):
        context = self._event_context_for(operation_id)
        body = {"operation_id": operation_id}
        if context is not None:
            body.update({"host_request_token": context[0], "event_request": context[1]})
        result = self._call("host_event_operation.recover" if context is not None else "operation.recover", body)
        if result.get("lease") is not None:
            _verify_signed_object(self.verifier, result["lease"])
        return result

    def issue_authority_receipt(self, expected, *, operation_id, operation_sha256):
        return self._call("receipt.issue", {"expected": json_value(expected),
                                             "operation_id": operation_id,
                                             "operation_sha256": operation_sha256})

    def verify_receipt(self, receipt):
        _verify_receipt(self.verifier, receipt)
        result = self._call("receipt.verify", {"receipt": json_value(receipt)})
        if not isinstance(result, Mapping) or set(result) != {"principal_id", "issuer"}:
            raise AuthorityError("The host receipt verifier returned an invalid principal.")
        return VerifiedPrincipal(result["principal_id"], result["issuer"])

    def admit_current(self, receipt, expected, *, permission, operation_id):
        body = {
            "receipt": json_value(receipt), "expected": json_value(expected),
            "permission": permission, "operation_id": operation_id,
        }
        context = self._event_context_for(operation_id) if permission == "write" else None
        if context is not None:
            body.update({"host_request_token": context[0], "event_request": context[1]})
        result = self._call("host_event_authority.admit" if context is not None else "authority.admit", body)
        proof = result.pop("signature", None)
        _verify_signed_mapping(self.verifier, result, proof)
        result["scope"] = tuple(result["scope"])
        return CurrentAdmission(**result)

    def admit_historical_read(self, expected, *, operation_id, historical_result):
        result = self._call("authority.historical_read", {
            "expected": json_value(expected), "operation_id": operation_id,
            "historical_result": json_value(historical_result),
        })
        proof = result.pop("signature", None)
        _verify_signed_mapping(self.verifier, result, proof)
        result["scope"] = tuple(result["scope"])
        return CurrentAdmission(**result)

    def planning_freeze_dependencies(self, operation_id, receipt_id):
        return self._call("freeze.dependencies", {"operation_id": operation_id, "receipt_id": receipt_id})

    def approve_planning_freeze(self, request):
        result = self._call("freeze.approve", {"request": request.to_mapping()})
        return _prepared_from_mapping(result)

    def verify_planning_freeze_approval(self, prepared):
        try:
            return self._call("freeze.verify_approval", {"prepared": _prepared_mapping(prepared)}) is True
        except AuthorityError:
            return False

    def issue_planning_freeze_receipt(self, prepared, expected, *, operation_id, operation_sha256):
        return self._call("freeze.issue_receipt", {
            "prepared": _prepared_mapping(prepared), "expected": json_value(expected),
            "operation_id": operation_id, "operation_sha256": operation_sha256,
        })

    def admit_planning_freeze(self, prepared, final_receipt, operation, dependencies):
        result = self._call("freeze.admit", {
            "prepared": _prepared_mapping(prepared), "receipt": json_value(final_receipt),
            "operation": json_value(operation),
            "dependencies": [item.to_mapping() for item in dependencies],
        })
        proof = result.pop("signature", None)
        _verify_signed_mapping(self.verifier, result, proof)
        return _lease_from_mapping(result)

    def check_planning_freeze_lease(self, lease):
        return self._call("freeze.check", {"lease": _lease_mapping(lease)}) is True

    def release_planning_freeze_lease(self, lease, outcome):
        return self._call("freeze.release", {"lease": _lease_mapping(lease),
                                             "outcome": _outcome_mapping(outcome)}) is not None

    def recover_planning_freeze_lease(self, operation_id, request_sha256):
        value = self._call("freeze.recover", {"operation_id": operation_id,
                                               "request_sha256": request_sha256})
        if (not isinstance(value, Mapping)
                or value.get("operation_id") != operation_id
                or value.get("request_sha256") != request_sha256):
            raise AuthorityError("Recovered freeze state does not match the exact requested operation.")
        if value.get("lease") is not None:
            _verify_signed_object(self.verifier, value["lease"])
            if (value["lease"].get("operation_id") != operation_id
                    or value["lease"].get("request_sha256") != request_sha256):
                raise AuthorityError("Recovered freeze lease does not match its exact operation.")
        lease = _lease_from_mapping(value["lease"]) if value.get("lease") else None
        recovered = RecoveredPlanningFreezeLease(
            value["status"], value["operation_id"], value["request_sha256"], lease,
            value.get("committed_event_sha256"), value.get("outcome_sha256"),
        )
        self._verified_recoveries.add(id(recovered))
        return recovered

    def verify_recovered_planning_freeze_lease(self, recovered):
        return (id(recovered) in self._verified_recoveries
                and (recovered.status == "not_admitted_aborted" or recovered.lease is not None))

    def revoke_receipt(self, receipt_id, *, operation_id):
        audit = self._call("receipt.revoke", {"receipt_id": receipt_id, "operation_id": operation_id})
        if (not isinstance(audit, Mapping) or audit.get("action") != "authority_receipt_revoke"
                or audit.get("operation_id") != operation_id
                or audit.get("result", {}).get("receipt_id") != receipt_id
                or not self.verify_revocation_audit(audit)):
            raise AuthorityError("The host did not return a signed audit for this exact revocation.")
        return audit

    def revoke_delegation(self, policy: DelegationPolicyV1, *, operation_id: str):
        if not isinstance(policy, DelegationPolicyV1):
            raise AuthorityError("Delegation revocation needs the exact typed policy identity.")
        audit = self._call("delegation.revoke", {
            "operation_id": operation_id, "policy_sha256": policy.policy_sha256,
            "delegation_id": policy.delegation_id,
            "delegation_version": policy.delegation_version,
        })
        if (not isinstance(audit, Mapping)
                or audit.get("action") != "authority_delegation_revoke"
                or audit.get("operation_id") != operation_id
                or audit.get("result", {}).get("policy_sha256") != policy.policy_sha256
                or not self.verify_revocation_audit(audit)):
            raise AuthorityError("The host did not return a signed audit for this exact delegation revocation.")
        return audit

    def verify_revocation_audit(self, audit):
        if (not isinstance(audit, Mapping)
                or audit.get("action") not in {"authority_receipt_revoke", "authority_delegation_revoke"}
                or not _text(audit.get("operation_id"))
                or not _is_sha(audit.get("target_sha256"))
                or not isinstance(audit.get("result"), Mapping)
                or audit["result"].get("idempotent") is not True
                or audit.get("result_sha256") != sha256_bytes(canonical_json(audit["result"]))):
            return False
        if (audit["action"] == "authority_receipt_revoke"
                and not _text(audit["result"].get("receipt_id"))):
            return False
        if (audit["action"] == "authority_delegation_revoke"
                and not _is_sha(audit["result"].get("policy_sha256"))):
            return False
        return _signed_object_valid(self.verifier, audit)


def _peer_uid(peer: socket.socket) -> int:
    if hasattr(socket, "SO_PEERCRED"):
        raw = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _, uid, _ = struct.unpack("3i", raw)
        return uid
    if hasattr(socket, "LOCAL_PEERCRED"):
        # Darwin xucred begins with version (u32), uid (u32), group count (i16).
        raw = peer.getsockopt(0, socket.LOCAL_PEERCRED, 128)
        version, uid, groups = struct.unpack_from("=IIh", raw)
        if version != 0 or not 0 <= groups <= 16:
            raise AuthorityError("The local socket peer credential record is invalid.")
        return uid
    raise AuthorityError("This platform has no supported local socket peer credential API.")


def _decode_frame(raw: bytes) -> dict:
    if not raw or len(raw) > _MAX_FRAME or not raw.endswith(b"\n"):
        raise AuthorityError("Local authority frame is missing or exceeds its bound.")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthorityError("Local authority frame is not valid JSON.") from exc
    request_schema = (isinstance(value, dict) and set(value) in ({
        "version", "request_id", "command", "payload",
    }, {"version", "request_id", "command", "payload", "principal_proof"})
        and _text(value.get("command")) and isinstance(value.get("payload"), dict))
    response_schema = (isinstance(value, dict) and set(value) in ({
        "version", "request_id", "result", "signature",
    }, {"version", "request_id", "error", "signature"}))
    if (not isinstance(value, dict) or value.get("version") != _PROTOCOL_VERSION
            or not _text(value.get("request_id")) or not (request_schema or response_schema)):
        raise AuthorityError("Local authority request has an invalid closed schema.")
    return value


def _read_frame(channel: socket.socket) -> bytes:
    chunks = bytearray()
    while len(chunks) <= _MAX_FRAME:
        chunk = channel.recv(min(65536, _MAX_FRAME + 1 - len(chunks)))
        if not chunk:
            break
        chunks.extend(chunk)
        if b"\n" in chunk:
            return bytes(chunks[:chunks.index(b"\n") + 1])
    raise AuthorityError("Local authority response is missing or exceeds its bound.")


def _is_sha(value):
    return isinstance(value, str) and _SHA_RE.fullmatch(value) is not None


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _target_sha(expected):
    return context_identity_sha256("authority_target", dict(expected))


def _require_policy_target(policy, expected):
    if (expected.get("policy_sha256") != policy["policy_sha256"]
            or expected.get("delegation_id") != policy["delegation_id"]
            or expected.get("delegation_version") != policy["delegation_version"]
            or not set(expected.get("scope", ())) <= set(policy["allowed_scopes"])):
        raise AuthorityError("Exact target does not match the current delegated policy.")


def _make_receipt(policy, expected, operation_id, operation_sha256):
    receipt = {
        "receipt_id": "host-receipt:" + uuid.uuid4().hex,
        "operation_id": operation_id, "operation_sha256": operation_sha256,
        "target": dict(expected), "action": expected["action"],
        "workflow_stream": expected.get("workflow_stream"),
        "policy_sha256": expected["policy_sha256"], "scope": list(expected["scope"]),
        "expected_parent_revision": expected["expected_parent_revision"],
        "expected_state_head_sha256": expected["expected_state_head_sha256"],
        "delegation_id": expected["delegation_id"],
        "delegation_version": expected["delegation_version"],
        "classification_target_sha256": expected.get("classification_target_sha256"),
        "graph_binding_sha256": expected.get("graph_binding_sha256"),
        "report_set_sha256": expected.get("report_set_sha256"),
        "prior_manifest_sha256": expected.get("prior_manifest_sha256"),
        "independent_intent_review_ref": expected.get("independent_intent_review_ref"),
        "source_record_refs": expected.get("source_record_refs"),
        "expires_at": min(policy["expires_at"], time.time() + 86400),
    }
    return receipt


def _receipt_body(receipt):
    if not isinstance(receipt, Mapping) or "signature" not in receipt:
        raise AuthorityError("A signed host authority receipt is required.")
    return {key: value for key, value in receipt.items() if key != "signature"}


def _sign_object(signer, value):
    value["signature"] = base64.b64encode(signer.sign(canonical_json(value))).decode("ascii")
    return value


def _signed_object_valid(verifier, value):
    if not isinstance(value, Mapping) or "signature" not in value:
        return False
    body = {key: item for key, item in value.items() if key != "signature"}
    try:
        signature = base64.b64decode(value["signature"], validate=True)
    except Exception:
        return False
    return verifier.verify(canonical_json(body), signature)


def _verify_signed_object(verifier, value):
    if not _signed_object_valid(verifier, value):
        raise AuthorityError("The host signature is invalid.")


def _verify_signed_mapping(verifier, body, signature):
    if not isinstance(body, Mapping) or not isinstance(signature, str):
        raise AuthorityError("The signed host response is incomplete.")
    try:
        decoded = base64.b64decode(signature, validate=True)
    except Exception as exc:
        raise AuthorityError("The signed host response is invalid.") from exc
    if not verifier.verify(canonical_json(body), decoded):
        raise AuthorityError("The signed host response is invalid.")


def _verify_receipt(verifier, receipt):
    _verify_signed_object(verifier, receipt)
    body = _receipt_body(receipt)
    if (not _text(body.get("receipt_id")) or not _text(body.get("operation_id"))
            or not _is_sha(body.get("operation_sha256")) or not isinstance(body.get("target"), Mapping)
            or body.get("action") != body["target"].get("action")
            or body.get("scope") != body["target"].get("scope")
            or not isinstance(body.get("expires_at"), (int, float))
            or time.time() >= body["expires_at"]):
        raise AuthorityError("The signed host receipt is expired or incomplete.")
    for field in ("workflow_stream", "policy_sha256", "expected_parent_revision",
                  "expected_state_head_sha256", "delegation_id", "delegation_version",
                  "classification_target_sha256", "graph_binding_sha256", "report_set_sha256",
                  "prior_manifest_sha256", "independent_intent_review_ref", "source_record_refs"):
        if body.get(field) != body["target"].get(field):
            raise AuthorityError("The signed host receipt does not mirror its exact target.")


def _receipt_matches_policy(receipt, policy):
    return (receipt.get("policy_sha256") == policy["policy_sha256"]
            and receipt.get("delegation_id") == policy["delegation_id"]
            and receipt.get("delegation_version") == policy["delegation_version"]
            and receipt.get("issuer", policy["issuer"]) == policy["issuer"]
            and set(receipt.get("scope", ())) <= set(policy["allowed_scopes"])
            and receipt.get("action") in policy["allowed_actions"])


def _store_receipt(db, receipt):
    db.execute("INSERT INTO local_authority_receipts "
               "(receipt_id,receipt_json,operation_id,operation_sha256,target_sha256) VALUES (?,?,?,?,?)",
               (receipt["receipt_id"], canonical_json(receipt).decode(), receipt["operation_id"],
                receipt["operation_sha256"], _target_sha(receipt["target"])))


def _require_stored_receipt(row, receipt):
    if row is None:
        raise AuthorityError("The signed host receipt is absent from the durable authority ledger.")
    if row["revoked_at"] is not None:
        raise AuthorityError("The exact host receipt is revoked.")
    if (row["operation_id"] != receipt.get("operation_id")
            or row["operation_sha256"] != receipt.get("operation_sha256")
            or row["target_sha256"] != _target_sha(receipt.get("target", {}))
            or row["receipt_json"] != canonical_json(receipt).decode()):
        raise AuthorityError("The signed host receipt differs from its exact durable ledger row.")


def _finite_number(value):
    return type(value) in {int, float} and math.isfinite(value)


def _make_current_admission(receipt, expected, permission, operation_id, principal):
    now = time.time()
    return {
        "principal_id": principal["principal_id"], "issuer": principal["issuer"],
        "receipt_id": receipt["receipt_id"], "delegation_id": receipt.get("delegation_id"),
        "delegation_version": receipt.get("delegation_version"),
        "delegation_status": "active", "action": expected["action"],
        "scope": list(expected["scope"]), "policy_sha256": expected["policy_sha256"],
        "expected_parent_revision": expected["expected_parent_revision"],
        "expected_state_head_sha256": expected["expected_state_head_sha256"],
        "exact_target_sha256": _target_sha(expected), "permission": permission,
        "operation_id": operation_id,
        "lease_id": "authority-lease:" + uuid.uuid4().hex,
        "lease_guarantee": "through_commit" if permission == "write" else "through_operation",
        "expires_at": now + 86400,
    }


def _freeze_request(value):
    from .authority import PlanningFreezeApprovalRequest
    fields = {"operation_id", "review_content_sha256", "target_ref", "authority_target_sha256",
              "final_delegation_id",
              "final_delegation_version", "report_set_sha256", "policy_sha256", "scope",
              "source_inventory", "dependencies_sha256", "preparatory_parent_revision",
              "preparatory_state_head_sha256", "graph_sha256", "manifest_sha256", "validator_version"}
    if not isinstance(value, Mapping) or set(value) != fields:
        raise AuthorityError("Planning freeze approval uses an invalid closed request.")
    from .authority import SourceApprovalDependency
    from .identity import RecordRef
    dependencies = tuple(SourceApprovalDependency.from_mapping(item) for item in value["source_inventory"])
    return PlanningFreezeApprovalRequest(
        value["operation_id"], value["review_content_sha256"], RecordRef.from_value(value["target_ref"]),
        value["authority_target_sha256"],
        value["final_delegation_id"], value["final_delegation_version"], value["report_set_sha256"],
        value["policy_sha256"], tuple(value["scope"]), dependencies, value["dependencies_sha256"],
        value["preparatory_parent_revision"], value["preparatory_state_head_sha256"],
        value["graph_sha256"], value["manifest_sha256"], value["validator_version"],
    )


def _record_mapping(record):
    return {"id": record.id, "revision": record.revision, "kind": record.kind,
            "schema_version": record.schema_version, "body": json_value(record.body),
            "content_sha256": record.content_sha256}


def _prepared_mapping(prepared):
    return {"request_sha256": prepared.request_sha256,
            "approval_content_record": _record_mapping(prepared.approval_content_record),
            "authenticated_actor_id": prepared.authenticated_actor_id,
            "authenticated_issuer": prepared.authenticated_issuer,
            "signed_approval_proof": json_value(prepared.signed_approval_proof)}


def _prepared_from_mapping(value):
    if not isinstance(value, Mapping) or set(value) != {
        "request_sha256", "approval_content_record", "authenticated_actor_id",
        "authenticated_issuer", "signed_approval_proof",
    }:
        raise AuthorityError("Prepared host approval has an invalid schema.")
    row = value["approval_content_record"]
    record = CanonicalRecord(row["id"], row["revision"], row["kind"], row["schema_version"], row["body"])
    if record.content_sha256 != row["content_sha256"]:
        raise AuthorityError("Prepared host approval content digest is invalid.")
    return PreparedPlanningFreezeApproval(
        value["request_sha256"], record, value["authenticated_actor_id"],
        value["authenticated_issuer"], value["signed_approval_proof"],
    )


def _lease_mapping(lease):
    if isinstance(lease, PlanningFreezeLease):
        return {"lease_id": lease.lease_id, "provider_epoch": lease.provider_epoch,
                "fencing_token": lease.fencing_token, "request_sha256": lease.request_sha256,
                "operation_id": lease.operation_id, "dependency_set_sha256": lease.dependency_set_sha256,
                "final_operation_sha256": lease.final_operation_sha256, "principal_id": lease.principal_id,
                "issuer": lease.issuer, "expires_at": lease.expires_at,
                "lease_guarantee": lease.lease_guarantee,
                "delegation_refs": [list(item) for item in lease.delegation_refs]}
    return dict(lease)


def _lease_from_mapping(value):
    if not isinstance(value, Mapping):
        raise AuthorityError("Host freeze lease is missing.")
    body = {key: item for key, item in value.items() if key != "signature"}
    body["delegation_refs"] = tuple(tuple(item) for item in body.get("delegation_refs", ()))
    return PlanningFreezeLease(**body)


def _outcome_mapping(outcome):
    if isinstance(outcome, PlanningFreezeOutcome):
        return {"status": outcome.status, "operation_id": outcome.operation_id,
                "request_sha256": outcome.request_sha256, "event_sha256": outcome.event_sha256}
    return dict(outcome)


def _make_freeze_lease(prepared, receipt, operation, dependencies, dependency_sha, ttl_seconds):
    from .authority import PlanningFreezeLease
    policy = receipt["target"]
    refs = [(item["receipt_id"], item["grant_id"], item["delegation_id"], item["delegation_version"])
            for item in dependencies]
    refs.append((receipt["receipt_id"], operation["operation_id"],
                 policy["delegation_id"], policy["delegation_version"]))
    return PlanningFreezeLease(
        "freeze-lease:" + operation["operation_id"], "local-authority-epoch-v1",
        "fence:" + uuid.uuid4().hex, prepared.request_sha256, operation["operation_id"],
        dependency_sha, operation["operation_sha256"],
        prepared.authenticated_actor_id, prepared.authenticated_issuer,
        time.time() + ttl_seconds, "through_commit", tuple(sorted(refs)),
    )

