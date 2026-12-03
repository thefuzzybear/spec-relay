"""Verify and retain host-signed check results provisionally.

This component verifies a result envelope against the operation record held by
the supervisor. It does not issue completion receipts or make results
admissible. Runtime authority remains a separate required gate.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat

from .errors import AuthorityError, ValidationError
from .identity import canonical_json, sha256_bytes


# One bounded transfer fits in the existing control frame. Legacy frame sizes
# remain unchanged, and signed result envelopes contain metadata, not streams.
_MAX_ENVELOPE_BYTES = 12 * 1024
_HASH = re.compile(r"[0-9a-f]{64}")
_OPERATION = re.compile(r"check-[0-9a-f]{32}")
_BODY_FIELDS = {
    "schema", "operation_id", "run_id", "task_id", "check_id", "plan_stream",
    "plan_sha256", "catalog_sha256", "check_sha256", "candidate_sha256",
    "source_snapshot_sha256", "candidate_head_commit", "candidate_tree_sha256",
    "materialized_snapshot_sha256", "execution_config_sha256", "isolation_policy_sha256",
    "image_ref", "image_digest", "container_executable", "container_executable_sha256",
    "host_runtime_identity_sha256", "daemon_operation_id", "daemon_request_sha256",
    "daemon_request_binding", "daemon_pid", "daemon_uid", "daemon_config_sha256",
    "daemon_socket_identity", "effective_environment_sha256",
    "verified_container_configuration", "exit_code", "timed_out", "outcome",
    "stdout_sha256", "stdout_bytes", "stderr_sha256", "stderr_bytes", "started_at", "finished_at",
}
_BINDING_FIELDS = {
    "schema", "run_id", "task_id", "candidate_sha256", "source_snapshot_sha256",
    "check_id", "plan_stream", "plan_sha256", "catalog_sha256", "check_sha256",
    "execution_config_sha256", "daemon_socket", "daemon_owner_uid",
    "daemon_socket_group_gid", "runtime_identity_sha256",
}


class HostCheckResultStore:
    """Supervisor-owned provisional store for signed result envelopes."""

    def __init__(self, directory, *, service_uid, verifier, public_key_sha256):
        from .cryptokit_signer import QualifiedCryptoKitEd25519Key

        if (not isinstance(verifier, QualifiedCryptoKitEd25519Key)
                or verifier.private_key_path is not None
                or type(service_uid) is not int or service_uid <= 0
                or not isinstance(public_key_sha256, str) or _HASH.fullmatch(public_key_sha256) is None
                or hashlib.sha256(bytes.fromhex("302a300506032b6570032100") + verifier.public_key).hexdigest()
                   != public_key_sha256):
            raise AuthorityError("Check result storage needs an operator-pinned CryptoKit public verifier.")
        self.directory = Path(directory)
        self.service_uid = service_uid
        self.verifier = verifier
        self.public_key_sha256 = public_key_sha256
        self._directory_identity = self._check_directory()

    def _check_directory(self):
        from .host_planning_runtime import _check_private_directory

        if (not self.directory.is_absolute() or not self.directory.is_dir()
                or self.directory.is_symlink()):
            raise AuthorityError("The provisional result directory must be pre-provisioned.")
        info = self.directory.lstat()
        if info.st_uid != self.service_uid or stat.S_IMODE(info.st_mode) & 0o077:
            raise AuthorityError("The provisional result directory is not private to the supervisor.")
        return _check_private_directory(self.directory)

    def stage(self, operation_record, result_sha256, envelope):
        """Verify a signed result against the protected operation and store it idempotently."""
        self._check_verifier()
        binding = self._validate_operation_record(operation_record)
        body, signature, encoded = self._validate_envelope(envelope, result_sha256, binding,
                                                           operation_record)
        from .host_planning_runtime import _check_private_directory
        from .protected_workspace import _libc, _require_no_acl

        _check_private_directory(self.directory, self._directory_identity)
        # One durable slot per acquired operation prevents a retry from
        # replacing the operation's result under a new content digest.
        path = self.directory / (operation_record["operation_id"] + ".json")
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        except FileNotFoundError:
            fd = None
        except OSError as exc:
            raise AuthorityError("The provisional result path is unsafe.") from exc
        if fd is not None:
            try:
                info = os.fstat(fd)
                _require_no_acl(_libc(), fd)
                existing = os.read(fd, _MAX_ENVELOPE_BYTES + 1)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.service_uid
                        or stat.S_IMODE(info.st_mode) & 0o077
                        or len(existing) > _MAX_ENVELOPE_BYTES or existing != encoded):
                    raise AuthorityError("A changed retry conflicts with the staged result.")
                return {"result_sha256": result_sha256, "envelope_sha256": sha256_bytes(encoded),
                        "operation_id": operation_record["operation_id"], "replayed": True}
            finally:
                os.close(fd)
        temp = self.directory / ("." + result_sha256 + "." + os.urandom(8).hex() + ".tmp")
        fd = None
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            info = os.fstat(fd)
            _require_no_acl(_libc(), fd)
            if info.st_uid != self.service_uid or stat.S_IMODE(info.st_mode) != 0o600:
                raise AuthorityError("The provisional result file is not protected.")
            view = memoryview(encoded)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise AuthorityError("The provisional result could not be persisted.")
                view = view[count:]
            os.fsync(fd)
            os.close(fd)
            fd = None
            try:
                os.link(temp, path, follow_symlinks=False)
            except FileExistsError:
                existing_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
                try:
                    existing_info = os.fstat(existing_fd)
                    _require_no_acl(_libc(), existing_fd)
                    if (not stat.S_ISREG(existing_info.st_mode)
                            or existing_info.st_uid != self.service_uid
                            or stat.S_IMODE(existing_info.st_mode) & 0o077):
                        raise AuthorityError("The existing provisional result is not protected.")
                    existing = os.read(existing_fd, _MAX_ENVELOPE_BYTES + 1)
                finally:
                    os.close(existing_fd)
                if existing != encoded:
                    raise AuthorityError("A changed retry conflicts with the staged result.")
                return {"result_sha256": result_sha256, "envelope_sha256": sha256_bytes(encoded),
                        "operation_id": operation_record["operation_id"], "replayed": True}
            directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                _require_no_acl(_libc(), directory_fd)
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as exc:
            raise AuthorityError("The provisional result could not be committed safely.") from exc
        finally:
            if fd is not None:
                os.close(fd)
            try:
                temp.unlink()
            except FileNotFoundError:
                pass
        return {"result_sha256": result_sha256, "envelope_sha256": sha256_bytes(encoded),
                "operation_id": operation_record["operation_id"], "replayed": False}

    def _check_verifier(self):
        from .cryptokit_signer import QualifiedCryptoKitEd25519Key

        if (not isinstance(self.verifier, QualifiedCryptoKitEd25519Key)
                or self.verifier.private_key_path is not None
                or hashlib.sha256(bytes.fromhex("302a300506032b6570032100")
                                  + self.verifier.public_key).hexdigest() != self.public_key_sha256):
            raise AuthorityError("The operator-pinned result verifier changed.")

    def _validate_operation_record(self, record):
        fields = {"operation_id", "request_sha256", "request_binding", "daemon_pid", "daemon_uid",
                  "daemon_socket", "daemon_config_sha256", "daemon_socket_path",
                  "daemon_socket_group_gid"}
        if not isinstance(record, dict) or set(record) != fields:
            raise AuthorityError("The supervisor operation record has an invalid schema.")
        if (not isinstance(record["operation_id"], str)
                or _OPERATION.fullmatch(record["operation_id"]) is None
                or not isinstance(record["request_sha256"], str)
                or _HASH.fullmatch(record["request_sha256"]) is None
                or not isinstance(record["request_binding"], dict)
                or sha256_bytes(canonical_json(record["request_binding"])) != record["request_sha256"]
                or type(record["daemon_pid"]) is not int or record["daemon_pid"] <= 0
                or type(record["daemon_uid"]) is not int or record["daemon_uid"] < 0
                or not isinstance(record["daemon_config_sha256"], str)
                or _HASH.fullmatch(record["daemon_config_sha256"]) is None
                or not isinstance(record["daemon_socket"], list) or len(record["daemon_socket"]) != 8
                or not isinstance(record["daemon_socket_path"], str)
                or type(record["daemon_socket_group_gid"]) not in (int, type(None))):
            raise AuthorityError("The supervisor operation record is malformed.")
        if (record["request_binding"].get("schema") != "context-check-daemon-operation-v1"
                or set(record["request_binding"]) != _BINDING_FIELDS
                or record["request_binding"].get("daemon_owner_uid") != record["daemon_uid"]
                or record["request_binding"].get("daemon_socket") != record["daemon_socket_path"]
                or record["request_binding"].get("daemon_socket_group_gid")
                   != record["daemon_socket_group_gid"]
                or any(type(record["daemon_socket"][index]) is not int for index in (0, 1, 2, 3, 4, 6, 7))
                or not isinstance(record["daemon_socket"][5], str)):
            raise AuthorityError("The supervisor request binding is malformed.")
        return record["request_binding"]

    def _validate_envelope(self, envelope, result_sha256, binding, operation_record):
        if (not isinstance(result_sha256, str) or _HASH.fullmatch(result_sha256) is None
                or not isinstance(envelope, dict) or set(envelope) != {"body", "signature"}):
            raise ValidationError("The result envelope schema is invalid.")
        body = envelope["body"]
        if not isinstance(body, dict) or set(body) != _BODY_FIELDS:
            raise ValidationError("The signed check result has an invalid schema.")
        try:
            signature = base64.b64decode(envelope["signature"], validate=True)
        except (ValueError, TypeError) as exc:
            raise ValidationError("The check result signature is invalid.") from exc
        body_bytes = canonical_json(body)
        encoded = canonical_json(envelope)
        if (len(encoded) > _MAX_ENVELOPE_BYTES or len(signature) != 64
                or sha256_bytes(body_bytes) != result_sha256):
            raise ValidationError("The check result size or digest is invalid.")
        if self.verifier.verify(body_bytes, signature) is not True:
            raise AuthorityError("The check result signature does not match the pinned host key.")
        if (body.get("schema") != "context-check-execution-result-v1"
                or not isinstance(body.get("operation_id"), str)
                or _OPERATION.fullmatch(body["operation_id"]) is None
                or not isinstance(body.get("daemon_operation_id"), str)
                or _OPERATION.fullmatch(body["daemon_operation_id"]) is None
                or body["daemon_operation_id"] != operation_record["operation_id"]
                or body["daemon_request_sha256"] != operation_record["request_sha256"]
                or body["daemon_request_binding"] != binding
                or body["daemon_pid"] != operation_record["daemon_pid"]
                or body["daemon_uid"] != operation_record["daemon_uid"]
                or body["daemon_config_sha256"] != operation_record["daemon_config_sha256"]
                or body["daemon_socket_identity"] != operation_record["daemon_socket"]
                or binding.get("daemon_socket") != operation_record["daemon_socket_path"]
                or binding.get("daemon_socket_group_gid") != operation_record["daemon_socket_group_gid"]
                or binding.get("daemon_owner_uid") != operation_record["daemon_uid"]):
            raise AuthorityError("The signed result does not bind the exact supervisor operation.")
        expected = {
            "run_id": "run_id", "task_id": "task_id", "check_id": "check_id",
            "plan_stream": "plan_stream", "plan_sha256": "plan_sha256",
            "catalog_sha256": "catalog_sha256", "check_sha256": "check_sha256",
            "candidate_sha256": "candidate_sha256", "source_snapshot_sha256": "source_snapshot_sha256",
            "execution_config_sha256": "execution_config_sha256",
            "host_runtime_identity_sha256": "runtime_identity_sha256",
        }
        if set(binding) != _BINDING_FIELDS or binding.get("schema") != "context-check-daemon-operation-v1":
            raise AuthorityError("The signed result operation binding has an invalid schema.")
        for body_field, binding_field in expected.items():
            if body.get(body_field) != binding.get(binding_field):
                raise AuthorityError("The signed result differs from its acquired operation binding.")
        for key in ("plan_sha256", "catalog_sha256", "check_sha256", "candidate_sha256",
                    "source_snapshot_sha256", "execution_config_sha256", "host_runtime_identity_sha256",
                    "candidate_tree_sha256", "materialized_snapshot_sha256", "isolation_policy_sha256",
                    "image_digest", "container_executable_sha256", "effective_environment_sha256",
                    "stdout_sha256", "stderr_sha256"):
            if not isinstance(body.get(key), str) or _HASH.fullmatch(body[key]) is None:
                raise ValidationError("The signed result contains an invalid digest.")
        if (type(body.get("daemon_pid")) is not int or type(body.get("daemon_uid")) is not int
                or type(body.get("timed_out")) is not bool
                or body.get("outcome") not in {"passed", "failed"}
                or type(body.get("stdout_bytes")) is not int or body["stdout_bytes"] < 0
                or type(body.get("stderr_bytes")) is not int or body["stderr_bytes"] < 0
                or body["stdout_bytes"] > 8 * 1024 * 1024
                or body["stderr_bytes"] > 8 * 1024 * 1024
                or type(body.get("exit_code")) not in (int, type(None))
                or not isinstance(body.get("verified_container_configuration"), dict)
                or not isinstance(body.get("image_ref"), str)
                or not isinstance(body.get("container_executable"), str)
                or not isinstance(body.get("candidate_head_commit"), str)
                or re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", body["candidate_head_commit"]) is None
                or any(type(body.get(key)) not in (int, float) or not math.isfinite(body[key])
                       for key in ("started_at", "finished_at"))
                or body["finished_at"] < body["started_at"]
                or body["outcome"] == "passed" and (body["timed_out"] or body["exit_code"] != 0)
                or body["outcome"] == "failed" and not (body["timed_out"] or body["exit_code"] != 0)):
            raise ValidationError("The signed check result contains invalid outcome fields.")
        return body, signature, encoded

