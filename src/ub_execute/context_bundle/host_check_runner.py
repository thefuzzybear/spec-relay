"""Run frozen context checks in pinned, disposable Docker containers."""

from __future__ import annotations

import base64
from contextlib import contextmanager
import ctypes
import errno
import hashlib
import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time
import uuid

from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes


_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_CONTAINER_BYTES = 1024 * 1024 * 1024
_CONTAINER_USER = "65532:65532"
_CONTAINER_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_IMAGE_ENV_DENY = re.compile(r"(?:TOKEN|PASSWORD|PASSWD|SECRET|CREDENTIAL|PRIVATE.?KEY|API.?KEY|ACCESS.?KEY|AUTH|COOKIE)")


class HostIsolatedCheckRunner:
    """Run one current candidate check inside an immutable image."""

    def __init__(self, planning_host, task_map_admission, *, docker_executable,
                 docker_sha256, docker_socket_path, service_uid, daemon_lease_client=None,
                 daemon_owner_uid=None, daemon_socket_group_gid=None, runtime_identity=None,
                 result_signer=None, result_verifier=None, result_public_key_sha256=None):
        from .host_event_admission import LocalTaskMapHistoryAdmission, _TaskMapHistoryLease
        from .host_event_commit import HostContextEventCommitService
        from .host_planning_runtime import HostPlanningRuntimeComposition
        from .cryptokit_signer import QualifiedCryptoKitEd25519Key

        if (not isinstance(planning_host, HostPlanningRuntimeComposition)
                or not isinstance(task_map_admission, LocalTaskMapHistoryAdmission)
                or task_map_admission.planning is not planning_host
                or not isinstance(task_map_admission.event_service, HostContextEventCommitService)
                or task_map_admission.event_service.authority_verifier is not planning_host.authority
                or not isinstance(task_map_admission.event_service.signer, QualifiedCryptoKitEd25519Key)
                or not isinstance(task_map_admission.event_service.verifier, QualifiedCryptoKitEd25519Key)
                or type(service_uid) is not int or service_uid <= 0
                or os.geteuid() != service_uid or service_uid == 0):
            raise AuthorityError("Check execution needs the protected planning, event, map, and service hosts.")
        self.planning_host = planning_host
        self.task_map_admission = task_map_admission
        self.event_service = task_map_admission.event_service
        self.docker = Path(docker_executable)
        self.docker_sha256 = docker_sha256
        self.docker_socket = Path(docker_socket_path)
        self.service_uid = service_uid
        self.daemon_owner_uid = service_uid if daemon_owner_uid is None else daemon_owner_uid
        self.daemon_socket_group_gid = daemon_socket_group_gid
        if (type(self.daemon_owner_uid) is not int or self.daemon_owner_uid < 0
                or type(daemon_socket_group_gid) not in (int, type(None))
                or daemon_socket_group_gid is not None and daemon_socket_group_gid < 0):
            raise ValidationError("The protected Docker daemon socket identity is invalid.")
        from .host_daemon_lease import HostDaemonLeaseClient
        if daemon_lease_client is not None and not isinstance(daemon_lease_client, HostDaemonLeaseClient):
            raise AuthorityError("Check execution needs the configured supervisor lease client.")
        if daemon_lease_client is not None and (
                daemon_lease_client.host_service_uid != service_uid
                or daemon_lease_client.service_uid != self.daemon_owner_uid):
            raise AuthorityError("The daemon lease client does not bind the host and daemon UIDs.")
        self.daemon_lease_client = daemon_lease_client
        self._active_daemon_lease = None
        if runtime_identity is not None:
            raise AuthorityError("A bounded, protected runtime identity provider is not available.")
        self.runtime_identity = None
        self._active_runtime_lease = None
        result_key_values = (result_signer, result_verifier, result_public_key_sha256)
        if any(value is not None for value in result_key_values):
            if any(value is None for value in result_key_values):
                raise ValidationError("Check result signing needs a separate pinned key pair.")
            if (not isinstance(result_signer, QualifiedCryptoKitEd25519Key)
                    or result_signer.private_key_path is None
                    or not isinstance(result_verifier, QualifiedCryptoKitEd25519Key)
                    or result_verifier.private_key_path is not None
                    or result_signer.public_key != result_verifier.public_key
                    or result_signer.public_key == self.event_service.signer.public_key
                    or not isinstance(result_public_key_sha256, str)
                    or hashlib.sha256(bytes.fromhex("302a300506032b6570032100")
                                      + result_signer.public_key).hexdigest() != result_public_key_sha256):
                raise AuthorityError("Check results need a separate operator-pinned CryptoKit key.")
        self._result_signer = result_signer
        self._result_verifier = result_verifier
        self._result_public_key_sha256 = result_public_key_sha256
        self._active_daemon_binding = None
        self._startup_recovery_complete = False
        self._docker_identity = _verify_host_executable(self.docker, docker_sha256)
        self._socket_identity = _verify_docker_socket(
            self.docker_socket, service_uid, socket_owner_uid=self.daemon_owner_uid,
            socket_group_gid=daemon_socket_group_gid,
            expected_peer_uid=self.daemon_owner_uid,
        )
        state_root = planning_host.runtime.store.root / "context-check-results"
        from .host_planning_runtime import _prepare_state_root, _check_private_directory
        _prepare_state_root(state_root)
        self.result_directory = state_root
        self._result_directory_identity = _check_private_directory(state_root)
        if (not Path(state_root).is_relative_to(Path("/Users"))
                or state_root.stat().st_uid != service_uid
                or stat.S_IMODE(state_root.stat().st_mode) & 0o077):
            raise AuthorityError("Docker snapshots need a private host directory shared by Docker Desktop.")
        self._signer = result_signer
        self._verifier = result_verifier
        if self.daemon_lease_client is not None and self.runtime_identity is not None:
            try:
                with self._exclusive_execution_lock():
                    with self._runtime_operation_lease() as runtime_sha:
                        with self._daemon_operation_lease(
                                "startup-recovery",
                                {"schema": "context-check-startup-recovery-v1",
                                 "result_directory": str(self.result_directory),
                                 "daemon_socket": str(self.docker_socket),
                                 "daemon_owner_uid": self.daemon_owner_uid,
                                 "daemon_socket_group_gid": self.daemon_socket_group_gid,
                                 "runtime_identity_sha256": runtime_sha}):
                            self._check_runner_identity()
                            self._reconcile_container_intents()
                            self._startup_recovery_complete = True
            except AuthorityError:
                # An absent or unqualified supervisor leaves execution closed.
                self._startup_recovery_complete = False

    def run(self, history_lease, candidate_lease, check_id):
        if getattr(self, "daemon_lease_client", None) is None or getattr(self, "runtime_identity", None) is None:
            raise AuthorityError("Qualified runtime and supervisor leases are required before check execution.")
        with self._exclusive_execution_lock():
            with self._runtime_operation_lease() as runtime_sha:
                binding = self._check_request_binding(history_lease, candidate_lease, check_id,
                                                      runtime_sha)
                operation_id = "check-" + uuid.uuid4().hex
                with self._daemon_operation_lease(operation_id, binding):
                    self._check_runner_identity()
                    if not self._startup_recovery_complete:
                        self._reconcile_container_intents()
                        self._startup_recovery_complete = True
                    return self._run_locked(history_lease, candidate_lease, check_id)

    @contextmanager
    def _runtime_operation_lease(self):
        raise AuthorityError("A bounded, protected runtime identity provider is not available.")
        yield  # pragma: no cover - keeps this fail-closed method a context manager

    def _check_request_binding(self, history_lease, candidate_lease, check_id, runtime_sha):
        from .host_event_admission import _TaskMapHistoryLease
        from .run_workspace_host import _TaskCandidateLease, _RunStartLease

        if (not isinstance(history_lease, _TaskMapHistoryLease)
                or history_lease.owner is not self.task_map_admission
                or not isinstance(candidate_lease, _TaskCandidateLease)
                or not isinstance(candidate_lease._workspace_lease, _RunStartLease)
                or history_lease.current() is not True or candidate_lease.current() is not True
                or not isinstance(check_id, str) or not check_id):
            raise AuthorityError("A daemon lease needs the exact current task and candidate bindings.")
        evidence = candidate_lease.evidence
        candidate = evidence.get("candidate")
        if (not isinstance(candidate, dict)
                or candidate.get("task_map_sha256") != history_lease.task_map.map_sha256
                or candidate.get("task_id") not in {task.task_id for task in history_lease.task_map.tasks}
                or evidence.get("candidate_sha256") != sha256_bytes(canonical_json(candidate))):
            raise AuthorityError("The daemon lease needs the current host-inspected candidate.")
        task = next(item for item in history_lease.task_map.tasks if item.task_id == candidate["task_id"])
        if check_id not in task.checks:
            raise AuthorityError("The current task map does not declare this check.")
        resolved = self._resolver().resolve(history_lease.plan_stream, task.task_id, check_id)
        config_sha = sha256_bytes(canonical_json(json_value(resolved.execution_config)))
        return {
            "schema": "context-check-daemon-operation-v1",
            "run_id": history_lease.run_id, "task_id": task.task_id,
            "candidate_sha256": evidence["candidate_sha256"],
            "source_snapshot_sha256": evidence["source_snapshot_sha256"],
            "check_id": check_id, "plan_stream": resolved.plan_stream,
            "plan_sha256": resolved.plan_sha256, "catalog_sha256": resolved.catalog_sha256,
            "check_sha256": resolved.check_sha256, "execution_config_sha256": config_sha,
            "daemon_socket": str(self.docker_socket),
            "daemon_owner_uid": self.daemon_owner_uid,
            "daemon_socket_group_gid": self.daemon_socket_group_gid,
            "runtime_identity_sha256": runtime_sha,
        }

    @contextmanager
    def _daemon_operation_lease(self, operation_id, binding):
        from .host_daemon_lease import _RemoteDaemonLease, _UnqualifiedTestDaemonLease

        if self.daemon_lease_client is None:
            raise AuthorityError("The supervisor daemon lease client is unavailable.")
        request_sha = sha256_bytes(canonical_json(binding))
        lease = self.daemon_lease_client.acquire(operation_id, request_sha, request_binding=binding)
        if (type(lease) is not _RemoteDaemonLease or lease.guarantee != "through_operation"
                or lease.operation_id != operation_id or lease.request_sha256 != request_sha
                or lease.daemon_uid != self.daemon_owner_uid
                or lease.socket_identity != self._socket_identity
                or type(lease.daemon_pid) is not int or lease.daemon_pid <= 0
                or lease.current() is not True):
            if type(lease) is _UnqualifiedTestDaemonLease:
                lease.release()
            elif type(lease) is _RemoteDaemonLease:
                lease.abandon()
            raise AuthorityError("Only a qualified, exact production daemon lease can run checks.")
        if self._active_daemon_lease is not None:
            lease.release()
            raise AuthorityError("A daemon operation lease is already active in this runner.")
        self._active_daemon_lease = lease
        self._active_daemon_binding = binding
        completed = False
        try:
            if lease.current() is not True:
                raise AuthorityError("The production daemon lease is not current.")
            yield lease
            if lease.current() is not True:
                raise AuthorityError("The production daemon lease changed before operation completion.")
            completed = True
        finally:
            self._active_daemon_lease = None
            self._active_daemon_binding = None
            if completed:
                try:
                    lease.release()
                except BaseException:
                    # A lost release acknowledgement leaves the supervisor
                    # outcome unknown. Any stored result remains provisional;
                    # result admission requires an authenticated completion receipt.
                    lease.abandon()
                    raise
            else:
                # Keep the durable supervisor marker if execution, cleanup, or
                # currentness failed. A caller must not clear an uncertain job.
                lease.abandon()

    @contextmanager
    def _exclusive_execution_lock(self):
        from .host_planning_runtime import _check_private_directory
        self.planning_host._check_state()
        _check_private_directory(self.result_directory, self._result_directory_identity)
        path = self.result_directory / ".runner.lock"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            info = os.fstat(fd)
            current = path.lstat()
            if ((info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)
                    or not stat.S_ISREG(info.st_mode) or info.st_uid != self.service_uid
                    or stat.S_IMODE(info.st_mode) & 0o077):
                raise AuthorityError("The runner lock is not a protected regular file.")
            from .protected_workspace import _libc, _require_no_acl
            _require_no_acl(_libc(), fd)
            fcntl.flock(fd, fcntl.LOCK_EX)
            after = path.lstat()
            if (info.st_dev, info.st_ino) != (after.st_dev, after.st_ino):
                raise AuthorityError("The protected runner lock changed during acquisition.")
            yield
        finally:
            os.close(fd)

    def _run_locked(self, history_lease, candidate_lease, check_id):
        """Run the exact frozen check for the held candidate and save its proof."""
        from .host_event_admission import _TaskMapHistoryLease
        from .run_workspace_host import _TaskCandidateLease, _RunStartLease

        if (not isinstance(history_lease, _TaskMapHistoryLease)
                or history_lease.owner is not self.task_map_admission
                or not isinstance(candidate_lease, _TaskCandidateLease)
                or not isinstance(candidate_lease._workspace_lease, _RunStartLease)
                or not isinstance(check_id, str) or not check_id):
            raise AuthorityError("Check execution needs the exact host task-map and candidate leases.")
        if history_lease.current() is not True or candidate_lease.current() is not True:
            raise AuthorityError("Check execution needs current run and candidate leases.")
        self._reconcile_container_intents()
        evidence = candidate_lease.evidence
        candidate = evidence.get("candidate")
        source = evidence.get("source")
        if (not isinstance(candidate, dict) or not isinstance(source, dict)
                or candidate.get("task_map_sha256") != history_lease.task_map.map_sha256
                or candidate.get("source_snapshot_sha256") != sha256_bytes(canonical_json(source))
                or candidate.get("task_id") not in {task.task_id for task in history_lease.task_map.tasks}
                or evidence.get("candidate_sha256") != sha256_bytes(canonical_json(candidate))
                or evidence.get("source_snapshot_sha256") != candidate.get("source_snapshot_sha256")):
            raise AuthorityError("The candidate lease does not bind the current task map and source.")
        task_id = candidate["task_id"]
        task = next(item for item in history_lease.task_map.tasks if item.task_id == task_id)
        if check_id not in task.checks:
            raise AuthorityError("The task map does not declare this check.")
        self._verify_run_candidate_binding(history_lease, candidate_lease, evidence)
        resolved = self._resolver().resolve(history_lease.plan_stream, task_id, check_id)
        config = json_value(resolved.execution_config)
        if (config.get("schema") != "context-check-execution-v2"
                or config["isolation_policy"].get("profile") != "docker_container_v1"
                or config["isolation_policy"].get("network") != {"mode": "none", "endpoints": []}
                or config["isolation_policy"].get("candidate_access") != "read_only"
                or config["isolation_policy"].get("scratch_access") != "private"
                or config["isolation_policy"].get("credential_access") != "deny"
                or config["isolation_policy"].get("child_processes") != "contained"):
            raise AuthorityError("The Docker runner does not support this frozen isolation policy.")
        self._check_runner_identity()
        image = config["runtime"]["image_ref"]
        image_env, image_id = self._verify_image_and_executable(image, config["runtime"])
        effective_env = self._effective_environment(image_env, config["environment"])
        snapshot = None
        container_id = None
        container_configuration = None
        started = time.time()
        outcome = "failed"
        exit_code = None
        stdout_digest, stdout_bytes = hashlib.sha256(), 0
        stderr_digest, stderr_bytes = hashlib.sha256(), 0
        timeout = False
        try:
            snapshot, snapshot_sha = _materialize_git_candidate(candidate_lease, evidence,
                                                               snapshot_parent=self.result_directory)
            container_id, container_configuration = self._create_container(
                config, resolved, snapshot, effective_env, image_id)
            if history_lease.current() is not True or candidate_lease.current() is not True:
                raise AuthorityError("A run or candidate lease changed before check launch.")
            self._check_runner_identity()
            code, stdout_digest, stdout_bytes, stderr_digest, stderr_bytes, timeout = self._start_container(
                container_id, config["timeout_seconds"],
            )
            exit_code = code
            if not timeout and code == 0:
                outcome = "passed"
            if history_lease.current() is not True or candidate_lease.current() is not True:
                raise AuthorityError("A run or candidate lease changed during check execution.")
        finally:
            try:
                if container_id is not None:
                    self._remove_container(container_id)
            finally:
                if snapshot is not None:
                    _remove_snapshot(snapshot)
        policy_sha = sha256_bytes(canonical_json(config["isolation_policy"]))
        config_sha = sha256_bytes(canonical_json(config))
        body = {
            "schema": "context-check-execution-result-v1",
            "operation_id": "check-" + uuid.uuid4().hex,
            "run_id": history_lease.run_id, "task_id": task_id, "check_id": check_id,
            "plan_stream": resolved.plan_stream, "plan_sha256": resolved.plan_sha256,
            "catalog_sha256": resolved.catalog_sha256, "check_sha256": resolved.check_sha256,
            "candidate_sha256": evidence["candidate_sha256"],
            "source_snapshot_sha256": evidence["source_snapshot_sha256"],
            "candidate_head_commit": source["head_commit"],
            "candidate_tree_sha256": source["tree_sha256"],
            "materialized_snapshot_sha256": snapshot_sha,
            "execution_config_sha256": config_sha, "isolation_policy_sha256": policy_sha,
            "image_ref": image, "image_digest": config["runtime"]["image_digest"],
            "container_executable": config["runtime"]["executable"],
            "container_executable_sha256": config["runtime"]["executable_sha256"],
            "host_runtime_identity_sha256": self._active_runtime_lease.binding_sha256,
            "daemon_operation_id": self._active_daemon_lease.operation_id,
            "daemon_request_sha256": self._active_daemon_lease.request_sha256,
            "daemon_request_binding": self._active_daemon_binding,
            "daemon_pid": self._active_daemon_lease.daemon_pid,
            "daemon_uid": self._active_daemon_lease.daemon_uid,
            "daemon_config_sha256": self._active_daemon_lease.daemon_config_sha256,
            "daemon_socket_identity": list(self._active_daemon_lease.socket_identity),
            "effective_environment_sha256": sha256_bytes(canonical_json(effective_env)),
            "verified_container_configuration": container_configuration,
            "exit_code": exit_code, "timed_out": timeout, "outcome": outcome,
            "stdout_sha256": stdout_digest.hexdigest(), "stdout_bytes": stdout_bytes,
            "stderr_sha256": stderr_digest.hexdigest(), "stderr_bytes": stderr_bytes,
            "started_at": started, "finished_at": time.time(),
        }
        if history_lease.current() is not True or candidate_lease.current() is not True:
            raise AuthorityError("A run or candidate lease changed before check evidence was signed.")
        self._check_runner_identity()
        result_sha = self._save_result(body)
        lease = self._active_daemon_lease
        if lease is None or lease.current() is not True:
            raise AuthorityError("The daemon lease changed before the result could be staged.")
        self._check_runner_identity()
        staged = lease.stage_result(result_sha, self._last_signed_envelope)
        if (staged.get("operation_id") != lease.operation_id
                or staged.get("result_sha256") != result_sha or lease.current() is not True):
            raise AuthorityError("The supervisor did not retain the exact provisional result.")
        self._check_runner_identity()
        return {"check_id": check_id, "status": outcome,
                "candidate_sha256": evidence["candidate_sha256"],
                "source_snapshot_sha256": evidence["source_snapshot_sha256"],
                "check_configuration_sha256": config_sha, "result_sha256": result_sha,
                "result": self.read_result(result_sha)}

    def _resolver(self):
        from .check_execution import FrozenCheckExecutionResolver
        return FrozenCheckExecutionResolver(self.planning_host)

    def _verify_run_candidate_binding(self, history_lease, candidate_lease, evidence):
        if (history_lease.current() is not True or candidate_lease.current() is not True
                or candidate_lease._workspace_lease._writer._client
                   is not self.planning_host.run_host._writer_authority):
            raise AuthorityError("The check candidate is outside the configured host writer authority.")
        history = self.event_service._history_snapshot(history_lease.run_id,
                                                       "context-run:" + history_lease.run_id)
        if (history.get("head") != {"revision": history_lease.run_head.revision,
                                    "event_sha256": history_lease.run_head.digest}
                or not history.get("events") or history["events"][0].get("event_type") != "runtime_initialized"):
            raise AuthorityError("The check candidate needs the exact authenticated run history.")
        genesis = history["events"][0]["payload"]
        project_id = genesis.get("project_id")
        spec = self.planning_host.run_host._specs.get(project_id)
        workspace = candidate_lease._workspace_lease
        if (spec is None or genesis.get("run_id") != history_lease.run_id
                or genesis.get("baseline_sha256") != spec.baseline.baseline_sha256
                or evidence.get("source", {}).get("baseline_sha256") != spec.baseline.baseline_sha256):
            raise AuthorityError("The check candidate does not match the run's configured baseline.")
        binding = {"schema": "context-run-workspace-v1", "run_id": history_lease.run_id,
                   "project_id": project_id, "repository_root": spec.repository_root,
                   "baseline_sha256": spec.baseline.baseline_sha256,
                   "envelope_sha256": genesis.get("frozen_bundle_sha256"),
                   "host_uid": spec.host_uid, "approved_volumes": [list(item) for item in spec.approved_volumes],
                   "git_executable": spec.git_executable, "git_sha256": spec.git_sha256,
                   "max_paths": spec.max_paths, "max_inventory_bytes": spec.max_inventory_bytes}
        if (sha256_bytes(canonical_json(binding)) != workspace._binding_sha256
                or Path(workspace.repository_root) != Path(spec.repository_root)):
            raise AuthorityError("The workspace lease does not bind this run and project.")
        self._check_runner_identity()

    def _check_runner_identity(self):
        # Runtime admission is a separate required gate. Keep the daemon and
        # socket checks below intact so a future qualified runtime provider
        # does not replace their independent identity checks.
        if (getattr(self, "runtime_identity", None) is None
                or getattr(self, "_active_runtime_lease", None) is None):
            raise AuthorityError("A bounded, protected runtime identity provider is not available.")
        from .host_daemon_lease import _RemoteDaemonLease
        lease = getattr(self, "_active_daemon_lease", None)
        if (type(lease) is not _RemoteDaemonLease or lease.guarantee != "through_operation"
                or lease.daemon_uid != self.daemon_owner_uid or lease.current() is not True):
            raise AuthorityError("A current production daemon lease is required for Docker access.")
        socket_identity = _verify_docker_socket(
            self.docker_socket, self.service_uid, socket_owner_uid=self.daemon_owner_uid,
            socket_group_gid=self.daemon_socket_group_gid,
            expected_peer_uid=lease.daemon_uid, expected_peer_pid=lease.daemon_pid,
        )
        if (_verify_host_executable(self.docker, self.docker_sha256) != self._docker_identity
                or socket_identity != lease.socket_identity
                or self._socket_identity is not None and socket_identity != self._socket_identity):
            raise AuthorityError("The Docker client or protected daemon socket changed.")
        self._socket_identity = socket_identity

    def _docker_env(self, config_directory):
        return {"PATH": "/usr/bin:/bin", "HOME": str(config_directory),
                "DOCKER_CONFIG": str(config_directory),
                "DOCKER_HOST": "unix://" + str(self.docker_socket), "LANG": "C"}

    def _docker_call(self, args, *, timeout=15, maximum=1024 * 1024):
        result = self._docker_raw(args, timeout=timeout, maximum=maximum)
        if result.returncode != 0:
            raise AuthorityError("The pinned Docker host rejected the exact container request.")
        return result.stdout

    def _docker_raw(self, args, *, timeout=15, maximum=1024 * 1024):
        from .host_planning_runtime import _check_private_directory
        self.planning_host._check_state()
        _check_private_directory(self.result_directory, self._result_directory_identity)
        self._check_runner_identity()
        with tempfile.TemporaryDirectory(prefix="docker-config-", dir=self.result_directory) as config_directory:
            os.chmod(config_directory, 0o700)
            try:
                result = subprocess.run([str(self.docker), *args], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        env=self._docker_env(config_directory), timeout=timeout,
                                        check=False, close_fds=True)
            except subprocess.TimeoutExpired as exc:
                raise AuthorityError("The Docker host operation exceeded its deadline.") from exc
        if len(result.stdout) > maximum or len(result.stderr) > maximum:
            raise AuthorityError("The Docker host response exceeds its byte limit.")
        return result

    def _verify_image_and_executable(self, image_ref, runtime):
        try:
            digest_lines = self._docker_call([
                "image", "inspect", "--format", "{{json .RepoDigests}}", image_ref,
            ], timeout=15).decode("utf-8").strip()
            environment_line = self._docker_call([
                "image", "inspect", "--format", "{{json .Config.Env}}", image_ref,
            ], timeout=15).decode("utf-8").strip()
            image_id = self._docker_call([
                "image", "inspect", "--format", "{{.Id}}", image_ref,
            ], timeout=15).decode("ascii").strip()
            repo_digests = json.loads(digest_lines)
            image_environment = json.loads(environment_line)
        except (UnicodeDecodeError, ValueError, TypeError) as exc:
            raise AuthorityError("The pinned Docker image metadata is invalid.") from exc
        if (not isinstance(repo_digests, list) or image_ref not in repo_digests
                or runtime["image_digest"] not in image_ref
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id)
                or not isinstance(image_environment, list)):
            raise AuthorityError("The exact digest-pinned Docker image is not available locally.")
        env = _environment_mapping(image_environment)
        self._validate_container_environment(env)
        name = "check-image-" + uuid.uuid4().hex
        created = self._create_named_container(name, [
            "create", "--pull=never", "--name", name, "--no-healthcheck", "--network", "none",
            "--read-only", "--cap-drop", "ALL", "--log-driver", "none",
            "--security-opt", "no-new-privileges:true",
            "--pids-limit", "1", "--user", _CONTAINER_USER,
            "--entrypoint", "/bin/true", image_ref,
        ], timeout=20).decode("ascii").strip()
        try:
            if not re.fullmatch(r"[0-9a-f]{64}", created):
                raise AuthorityError("Docker returned an invalid image inspection container ID.")
            with tempfile.TemporaryDirectory(prefix="check-executable-", dir=self.result_directory) as directory:
                destination = Path(directory) / "executable"
                self._docker_call(["cp", created + ":" + runtime["executable"], str(destination)],
                                  timeout=20, maximum=4096)
                info = destination.lstat()
                if (not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111
                        or _hash_file(destination) != runtime["executable_sha256"]):
                    raise AuthorityError("The executable bytes inside the pinned image do not match.")
        finally:
            self._remove_container(created)
        return env, image_id

    def _validate_container_environment(self, environment):
        for key in environment:
            if _IMAGE_ENV_DENY.search(key.upper()) or key in {
                    "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "BASH_ENV", "ENV",
                    "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
                    "HOME", "TMPDIR", "DOCKER_HOST", "DOCKER_CONFIG"}:
                raise AuthorityError("The pinned image contains a blocked environment variable.")

    def _effective_environment(self, image_env, approved):
        values = dict(image_env)
        values["HOME"] = "/tmp"
        values["TMPDIR"] = "/tmp"
        values.update(approved)
        for key in values:
            if _IMAGE_ENV_DENY.search(key.upper()) or key in {
                    "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "BASH_ENV", "ENV",
                    "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
                    "DOCKER_HOST", "DOCKER_CONFIG"}:
                raise AuthorityError("The effective check environment contains a blocked key.")
        path = values.get("PATH", _CONTAINER_PATH)
        for part in path.split(":"):
            if (not part.startswith("/") or ".." in PurePosixPath(part).parts
                    or part in {"/workspace", "/tmp"} or part.startswith("/workspace/")
                    or part.startswith("/tmp/")):
                raise AuthorityError("The container PATH must use immutable image directories.")
        values["PATH"] = path
        return dict(sorted(values.items()))

    def _create_container(self, config, resolved, snapshot, environment, image_id):
        runtime = config["runtime"]
        if any(character in str(snapshot) for character in ",:\n\r"):
            raise AuthorityError("The candidate snapshot path cannot be represented as a Docker mount.")
        working = "/workspace" if config["working_directory"] == "." else (
            "/workspace/" + config["working_directory"])
        name = "context-check-" + uuid.uuid4().hex
        args = ["create", "--pull=never", "--name", name,
                "--no-healthcheck", "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--log-driver", "none",
                "--security-opt", "no-new-privileges:true", "--pids-limit", "64",
                "--memory", "2g", "--cpus", "2", "--user", _CONTAINER_USER,
                "--mount", "type=bind,src=" + str(snapshot) + ",dst=/workspace,readonly",
                "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=256m,mode=1777",
                "--workdir", working]
        for key, value in sorted(environment.items()):
            args.extend(("--env", key + "=" + value))
        args.extend(("--entrypoint", runtime["executable"], runtime["image_ref"], *config["argv"]))
        created = self._create_named_container(name, args, timeout=30)
        container = created.decode("ascii").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise AuthorityError("Docker returned an invalid check container ID.")
        try:
            observed = self._verify_container_configuration(container, config, snapshot, environment, image_id)
        except BaseException:
            self._remove_container(container)
            raise
        return container, observed

    def _verify_container_configuration(self, container_id, config, snapshot, environment, image_id):
        try:
            values = json.loads(self._docker_call(["inspect", container_id], timeout=10,
                                                  maximum=1024 * 1024))
            item = values[0]
            host, process = item["HostConfig"], item["Config"]
            mounts = item["Mounts"]
            env = _environment_mapping_last(process.get("Env", []))
        except (ValueError, TypeError, KeyError, IndexError, UnicodeDecodeError) as exc:
            raise AuthorityError("Docker returned malformed container configuration.") from exc
        binds = [mount for mount in mounts if mount.get("Type") == "bind"]
        allowed_mounts = {"/workspace", "/tmp"}
        tmpfs_text = host.get("Tmpfs", {}).get("/tmp")
        tmpfs_options = set(tmpfs_text.split(",")) if isinstance(tmpfs_text, str) else set()
        expected_working = "/workspace" if config["working_directory"] == "." else (
            "/workspace/" + config["working_directory"])
        daemon = self._docker_call(["info", "--format", "{{json .SecurityOptions}} {{.ServerVersion}}"],
                                   timeout=15, maximum=4096).decode("utf-8").strip()
        try:
            security_text, server_version = daemon.rsplit(" ", 1)
            daemon_security = json.loads(security_text)
        except (ValueError, TypeError) as exc:
            raise AuthorityError("Docker did not report its active seccomp profile.") from exc
        if (item.get("Image") != image_id or process.get("Image") != config["runtime"]["image_ref"]
                or process.get("User") != _CONTAINER_USER
                or process.get("Entrypoint") != [config["runtime"]["executable"]]
                or process.get("Cmd", []) != config["argv"] or process.get("WorkingDir") != expected_working
                or process.get("Healthcheck") not in (None, {}, {"Test": ["NONE"]})
                or env != environment
                or item.get("State", {}).get("Status") != "created"
                or host.get("NetworkMode") != "none" or host.get("ReadonlyRootfs") is not True
                or host.get("Privileged") is not False or set(host.get("CapDrop") or ()) != {"ALL"}
                or host.get("CapAdd") not in (None, [])
                or host.get("LogConfig", {}).get("Type") != "none"
                or host.get("SecurityOpt") != ["no-new-privileges:true"]
                or "seccomp=unconfined" in host.get("SecurityOpt", ())
                or not isinstance(daemon_security, list)
                or not any(value == "name=seccomp,profile=builtin" for value in daemon_security)
                or not isinstance(server_version, str) or not server_version
                or host.get("PidsLimit") != 64 or host.get("Memory") != 2 * 1024 * 1024 * 1024
                or host.get("NanoCpus") != 2_000_000_000 or len(binds) != 1
                or binds[0].get("Source") != str(snapshot) or binds[0].get("Destination") != "/workspace"
                or binds[0].get("RW") is not False or host.get("Binds") not in (None, [])
                or host.get("Mounts") != [{"Type": "bind", "Source": str(snapshot),
                                            "Target": "/workspace", "ReadOnly": True}]
                or any(mount.get("Destination") not in allowed_mounts for mount in mounts)
                or len(mounts) != len({mount.get("Destination") for mount in mounts})
                or any(mount.get("Destination") == "/tmp"
                       and (mount.get("Type") != "tmpfs" or mount.get("RW") is not True) for mount in mounts)
                or not {"rw", "nosuid", "nodev", "noexec", "mode=1777"}.issubset(tmpfs_options)
                or not any(option in {"size=268435456", "size=256m"} for option in tmpfs_options)
                or "exec" in tmpfs_options
                or host.get("PidMode") not in ("", None) or host.get("IpcMode") not in ("", "private", None)
                or host.get("Devices") not in (None, []) or host.get("DeviceRequests") not in (None, [])
                or process.get("Volumes") not in (None, {})):
            raise AuthorityError("The created container does not match the frozen isolation policy.")
        observed = {
            "image_id": item["Image"], "image_ref": process["Image"],
            "network_mode": host["NetworkMode"], "readonly_rootfs": host["ReadonlyRootfs"],
            "candidate_mount": {key: binds[0][key] for key in ("Type", "Source", "Destination", "RW")},
            "tmpfs": host["Tmpfs"], "user": process["User"],
            "cap_drop": host["CapDrop"], "security_options": host["SecurityOpt"],
            "seccomp_profile": "builtin", "daemon_security_options": daemon_security,
            "daemon_server_version": server_version, "pids_limit": host["PidsLimit"],
            "memory_bytes": host["Memory"], "nano_cpus": host["NanoCpus"],
            "effective_environment_sha256": sha256_bytes(canonical_json(env)),
        }
        return observed

    def _start_container(self, container_id, timeout):
        process = subprocess.Popen([str(self.docker), "start", "--attach", container_id],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=self._docker_env(self.result_directory),
                                   close_fds=True, start_new_session=True, bufsize=0)
        stdout, stderr = hashlib.sha256(), hashlib.sha256()
        out_bytes = err_bytes = 0
        timed_out = False
        deadline = time.monotonic() + timeout
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ, "stdout")
                selector.register(process.stderr, selectors.EVENT_READ, "stderr")
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        timed_out = True
                        break
                    for key, _ in selector.select(0):
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            key.fileobj.close()
                            continue
                        if key.data == "stdout":
                            out_bytes += len(chunk)
                            stdout.update(chunk)
                        else:
                            err_bytes += len(chunk)
                            stderr.update(chunk)
                        if out_bytes > _MAX_OUTPUT_BYTES or err_bytes > _MAX_OUTPUT_BYTES:
                            timed_out = True
                            break
                    if timed_out:
                        break
            if timed_out:
                self._kill_container(container_id)
                _kill_process(process)
                return None, stdout, out_bytes, stderr, err_bytes, True
            remaining = max(0.1, deadline - time.monotonic())
            try:
                docker_status = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                self._kill_container(container_id)
                _kill_process(process)
                return None, stdout, out_bytes, stderr, err_bytes, True
            if docker_status != 0:
                return docker_status, stdout, out_bytes, stderr, err_bytes, False
            result = self._docker_call(["inspect", "--format", "{{.State.ExitCode}}", container_id],
                                       timeout=10, maximum=128).decode("ascii").strip()
            if not re.fullmatch(r"[0-9]{1,3}", result):
                raise AuthorityError("Docker returned an invalid container exit status.")
            return int(result), stdout, out_bytes, stderr, err_bytes, False
        finally:
            for stream in (process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
            if process.poll() is None:
                _kill_process(process)

    def _kill_container(self, container_id):
        try:
            self._docker_call(["kill", container_id], timeout=10, maximum=4096)
        except AuthorityError:
            pass

    def _remove_container(self, container_id):
        if not re.fullmatch(r"[0-9a-f]{64}", container_id):
            raise AuthorityError("Refusing to remove an invalid Docker container identity.")
        intent = self._intent_for_id(container_id)
        if intent is None:
            raise AuthorityError("Container cleanup has no durable pre-create intent.")
        self._recover_named_intent(intent["name"], container_id)

    def _remove_named_container(self, name):
        if not re.fullmatch(r"(?:context-check|check-image)-[0-9a-f]{32}", name):
            raise AuthorityError("Refusing to recover a container with an invalid name.")
        result = self._docker_call(["ps", "-aq", "--no-trunc", "--filter", "name=^/" + name + "$"],
                                   timeout=10, maximum=4096).decode("ascii").splitlines()
        if not result:
            raise AuthorityError("A container intent has no current container; supervisor recovery is required.")
        if len(result) != 1 or not re.fullmatch(r"[0-9a-f]{64}", result[0]):
            raise AuthorityError("Docker returned an ambiguous lost-create recovery result.")
        self._remove_container(result[0])

    def _create_named_container(self, name, args, *, timeout):
        self._write_container_intent(name)
        try:
            output = self._docker_call(args, timeout=timeout, maximum=4096)
        except BaseException:
            # A timed-out Docker request can still complete after the client exits.
            self._recover_named_intent(name)
            raise
        container_id = output.decode("ascii", errors="strict").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", container_id):
            raise AuthorityError("Docker returned an invalid container identity.")
        self._write_container_intent(name, container_id)
        return output

    def _write_container_intent(self, name, container_id=None):
        body = {"schema": "context-check-container-intent-v1", "name": name,
                "container_id": container_id}
        intent = self.result_directory / (".container-intent-" + name + ".json")
        temp = self.result_directory / ("." + uuid.uuid4().hex + ".tmp")
        encoded = canonical_json(body)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            view = memoryview(encoded)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise AuthorityError("The host could not persist its container cleanup intent.")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.replace(temp, intent)
            directory_fd = os.open(self.result_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass

    def _intent_for_id(self, container_id):
        for path in self.result_directory.glob(".container-intent-*.json"):
            try:
                body = json.loads(path.read_bytes())
            except (OSError, ValueError) as exc:
                raise AuthorityError("A durable Docker cleanup intent is malformed.") from exc
            if body.get("container_id") == container_id:
                return body
        return None

    def _reconcile_container_intents(self):
        for path in self.result_directory.glob(".container-intent-*.json"):
            try:
                body = json.loads(path.read_bytes())
                name, container_id = body["name"], body["container_id"]
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise AuthorityError("A durable Docker cleanup intent is malformed.") from exc
            if (body.get("schema") != "context-check-container-intent-v1"
                    or not re.fullmatch(r"(?:context-check|check-image)-[0-9a-f]{32}", name)
                    or path.name != ".container-intent-" + name + ".json"
                    or container_id is not None and not re.fullmatch(r"[0-9a-f]{64}", container_id)):
                raise AuthorityError("A durable Docker cleanup intent is invalid.")
            self._recover_named_intent(name, container_id)

    def _recover_named_intent(self, name, container_id=None):
        if container_id is None:
            result = self._docker_call(["ps", "-aq", "--no-trunc", "--filter", "name=^/" + name + "$"],
                                       timeout=10, maximum=4096).decode("ascii").splitlines()
            if not result:
                # Keep the durable intent; one empty observation cannot exclude a late create.
                raise AuthorityError("A lost Docker create remains unresolved; supervisor recovery is required.")
            if len(result) != 1 or not re.fullmatch(r"[0-9a-f]{64}", result[0]):
                raise AuthorityError("Docker returned an ambiguous lost-create recovery result.")
            container_id = result[0]
        removal = self._docker_raw(["rm", "-f", container_id], timeout=15, maximum=4096)
        if removal.returncode != 0:
            diagnostic = (removal.stderr + removal.stdout).decode("utf-8", errors="replace").strip()
            expected = re.escape(container_id)
            if re.fullmatch(r"(?:Error:|Error response from daemon:) No such container: "
                            + expected, diagnostic) is None:
                raise AuthorityError("Docker could not prove removal of the check container.")
        self._assert_container_absent(container_id)
        path = self.result_directory / (".container-intent-" + name + ".json")
        try:
            path.unlink()
        except FileNotFoundError as exc:
            raise AuthorityError("The durable Docker cleanup intent disappeared.") from exc

    def _assert_container_absent(self, container_id):
        result = self._docker_raw(["inspect", container_id], timeout=5, maximum=4096)
        if result.returncode == 0:
            raise AuthorityError("Docker did not remove the check container and its descendants.")
        diagnostic = result.stderr.decode("utf-8", errors="replace").strip().lower()
        expected = re.escape(container_id)
        missing = (r"(?:error:|error response from daemon:) no such (?:container|object): "
                   + expected)
        if (result.returncode != 1 or result.stdout.strip() not in (b"", b"[]")
                or re.fullmatch(missing, diagnostic) is None):
            raise AuthorityError("Docker could not prove that the check container was removed.")

    def _save_result(self, body):
        from .host_planning_runtime import _check_private_directory
        self._check_runner_identity()
        if self._signer is None or self._verifier is None:
            raise AuthorityError("A separate operator-pinned check result key is not configured.")
        self.planning_host._check_state()
        directory_fd = os.open(self.result_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        temp_name = "." + uuid.uuid4().hex + ".tmp"
        result_sha = sha256_bytes(canonical_json(body))
        final_name = result_sha + ".json"
        signature = base64.b64encode(self._signer.sign(canonical_json(body))).decode("ascii")
        if self._verifier.verify(canonical_json(body), base64.b64decode(signature, validate=True)) is not True:
            os.close(directory_fd)
            raise AuthorityError("The host result signature did not verify.")
        self._check_runner_identity()
        envelope = {"body": body, "signature": signature}
        self._last_signed_envelope = envelope
        encoded = canonical_json(envelope)
        file_fd = None
        try:
            _check_private_directory(self.result_directory, self._result_directory_identity)
            file_fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                              0o600, dir_fd=directory_fd)
            view = memoryview(encoded)
            while view:
                written = os.write(file_fd, view)
                if written <= 0:
                    raise AuthorityError("The host could not persist the check result.")
                view = view[written:]
            os.fsync(file_fd)
            os.close(file_fd)
            file_fd = None
            os.link(temp_name, final_name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
                    follow_symlinks=False)
            os.unlink(temp_name, dir_fd=directory_fd)
            os.fsync(directory_fd)
        except OSError as exc:
            raise AuthorityError("The host could not commit the durable check result.") from exc
        finally:
            if file_fd is not None:
                os.close(file_fd)
            try:
                os.unlink(temp_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            os.close(directory_fd)
        return result_sha

    def read_result(self, result_sha256):
        # Results are not admissible until a bounded runtime identity and a
        # durable supervisor completion receipt are available.
        self._check_runner_identity()
        self._verify_completion_receipt(result_sha256)
        from .host_planning_runtime import _check_private_directory
        if not re.fullmatch(r"[0-9a-f]{64}", result_sha256):
            raise ValidationError("Check result identity must use SHA-256.")
        self.planning_host._check_state()
        _check_private_directory(self.result_directory, self._result_directory_identity)
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        directory_fd = None
        try:
            directory_fd = os.open(self.result_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            fd = os.open(result_sha256 + ".json", flags, dir_fd=directory_fd)
            with os.fdopen(fd, "rb") as stream:
                raw = stream.read(1024 * 1024 + 1)
        except OSError as exc:
            raise AuthorityError("The durable check result is unavailable.") from exc
        finally:
            if directory_fd is not None:
                os.close(directory_fd)
        if len(raw) > 1024 * 1024:
            raise AuthorityError("The durable check result exceeds its byte limit.")
        try:
            envelope = json.loads(raw)
            body = envelope["body"]
            signature = base64.b64decode(envelope["signature"], validate=True)
        except (ValueError, TypeError, KeyError) as exc:
            raise AuthorityError("The durable check result is malformed.") from exc
        if (sha256_bytes(canonical_json(body)) != result_sha256
                or self._verifier.verify(canonical_json(body), signature) is not True):
            raise AuthorityError("The durable check result signature or digest is invalid.")
        return {"body": body, "signature": envelope["signature"], "result_sha256": result_sha256}

    def _verify_completion_receipt(self, result_sha256):
        """Fail closed until the supervisor exposes an authenticated durable completion proof."""
        raise AuthorityError("A durable supervisor completion receipt verifier is not available.")


def _materialize_git_candidate(candidate_lease, evidence, *, snapshot_parent):
    from .baseline import _validate_repo_path
    from .baseline_git_index import _parse_index, _read_index_blobs, _validate_index_flags
    from .run_workspace_host import _RunStartLease

    workspace = candidate_lease._workspace_lease
    if not isinstance(workspace, _RunStartLease) or candidate_lease.current() is not True:
        raise AuthorityError("Candidate materialization needs a current protected workspace.")
    reader = workspace.git_reader
    root = reader.repository_root(workspace.repository_root)
    object_format, head = reader.identity(root)
    source = evidence["source"]
    if (object_format != source["object_format"] or head != source["head_commit"]
            or reader._read(root, ("diff", "--cached", "--quiet", "HEAD", "--"), 1)
            or reader._read(root, ("status", "--porcelain=v1", "-z", "--untracked-files=all"),
                            workspace.max_inventory_bytes)):
        raise AuthorityError("The candidate changed after host inspection.")
    index_raw = reader._read(root, ("ls-files", "--stage", "-z"), workspace.max_inventory_bytes)
    entries = _parse_index(index_raw, object_format, workspace.max_paths)
    flags_raw = reader._read(root, ("ls-files", "--debug", "-z"), workspace.max_inventory_bytes)
    _validate_index_flags(flags_raw, entries)
    blobs = _read_index_blobs(reader.git, root, entries, object_format, workspace.policy,
                              workspace.budget.byte_ceiling, reader.deadline)
    if candidate_lease.current() is not True or reader.identity(root) != (object_format, head):
        raise AuthorityError("The candidate changed during snapshot materialization.")
    parent = Path(snapshot_parent)
    if (not parent.is_absolute() or not parent.is_relative_to(Path("/Users"))
            or parent.stat().st_uid != os.geteuid() or stat.S_IMODE(parent.stat().st_mode) & 0o077):
        raise AuthorityError("Candidate snapshots need a protected Docker-shared host directory.")
    temporary = Path(tempfile.mkdtemp(prefix="context-check-candidate-", dir=parent))
    os.chmod(temporary, 0o700)
    root_fd = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        material = []
        symlinks = []
        for path, mode, oid in entries:
            _validate_repo_path(path)
            raw = blobs[oid]
            if mode == "120000":
                symlinks.append((path, raw))
            else:
                _write_candidate_file(root_fd, path, raw, 0o555 if mode == "100755" else 0o444)
            material.append({"path": path, "mode": mode, "blob_sha256": sha256_bytes(raw)})
        for path, raw in symlinks:
            target = os.fsdecode(raw)
            if not target or "\0" in target:
                raise AuthorityError("The candidate contains an invalid symbolic link.")
            _write_candidate_symlink(root_fd, path, target)
        _make_candidate_read_only(root_fd)
    except BaseException:
        os.close(root_fd)
        _remove_snapshot(temporary)
        raise
    os.close(root_fd)
    if candidate_lease.current() is not True:
        _remove_snapshot(temporary)
        raise AuthorityError("The candidate lease changed after snapshot materialization.")
    digest = sha256_bytes(canonical_json({"head_commit": head, "object_format": object_format,
                                         "entries": material}))
    return temporary, digest


def _write_candidate_file(root_fd, path, content, mode):
    parent, name = _candidate_parent(root_fd, path)
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            view = memoryview(content)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise AuthorityError("The host could not write the candidate snapshot.")
                view = view[written:]
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _write_candidate_symlink(root_fd, path, target):
    parent, name = _candidate_parent(root_fd, path)
    try:
        os.symlink(target, name, dir_fd=parent)
    finally:
        os.close(parent)


def _candidate_parent(root_fd, path):
    parts = PurePosixPath(path).parts
    if not parts or PurePosixPath(path).is_absolute() or ".." in parts:
        raise AuthorityError("The candidate path is unsafe for materialization.")
    parent = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        return parent, parts[-1]
    except BaseException:
        os.close(parent)
        raise


def _make_candidate_read_only(root_fd):
    for name in os.listdir(root_fd):
        info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
            try:
                _make_candidate_read_only(child)
                os.fchmod(child, 0o555)
            finally:
                os.close(child)
    os.fchmod(root_fd, 0o555)


def _remove_snapshot(path):
    def repair(function, value, _error):
        try:
            os.chmod(value, 0o700, follow_symlinks=False)
            function(value)
        except OSError:
            pass
    shutil.rmtree(path, onerror=repair)


def _environment_mapping(values):
    if values is None:
        return {}
    if not isinstance(values, list):
        raise AuthorityError("The pinned image environment is invalid.")
    result = {}
    for item in values:
        if not isinstance(item, str) or "=" not in item:
            raise AuthorityError("The pinned image environment is invalid.")
        key, value = item.split("=", 1)
        if not key or key in result or _IMAGE_ENV_DENY.search(key.upper()) or "\0" in value:
            raise AuthorityError("The pinned image environment contains a blocked key.")
        result[key] = value
    return result


def _environment_mapping_last(values):
    if not isinstance(values, list):
        raise AuthorityError("The created container environment is invalid.")
    result = {}
    for item in values:
        if not isinstance(item, str) or "=" not in item:
            raise AuthorityError("The created container environment is invalid.")
        key, value = item.split("=", 1)
        if not key or "\0" in value:
            raise AuthorityError("The created container environment is invalid.")
        result[key] = value
    return result


def _verify_host_executable(path, expected_sha256):
    from .check_execution import _inspect_executable
    return _inspect_executable(str(path), expected_sha256)


def _verify_docker_socket(path, service_uid, *, socket_owner_uid=None,
                          socket_group_gid=None, expected_peer_uid=None,
                          expected_peer_pid=None):
    socket_owner_uid = service_uid if socket_owner_uid is None else socket_owner_uid
    expected_peer_uid = socket_owner_uid if expected_peer_uid is None else expected_peer_uid
    if (type(service_uid) is not int or service_uid < 0
            or type(socket_owner_uid) is not int or socket_owner_uid < 0
            or type(socket_group_gid) not in (int, type(None))
            or socket_group_gid is not None and socket_group_gid < 0
            or type(expected_peer_uid) is not int or expected_peer_uid < 0
            or type(expected_peer_pid) not in (int, type(None))
            or expected_peer_pid is not None and expected_peer_pid <= 0
            or not path.is_absolute() or os.path.normpath(str(path)) != str(path)
            or not stat.S_ISSOCK(path.lstat().st_mode)):
        raise AuthorityError("The Docker daemon endpoint must be a direct Unix socket.")
    library = __import__("ub_execute.context_bundle.protected_workspace", fromlist=["_libc", "_require_no_acl"])
    libc = library._libc()
    descriptors = []
    connection = None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptors.append(os.open("/", flags))
        parent_components = path.parts[1:-1]
        for index, component in enumerate(parent_components):
            descriptors.append(os.open(component, flags, dir_fd=descriptors[-1]))
            info = os.fstat(descriptors[-1])
            mode = stat.S_IMODE(info.st_mode)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, service_uid, socket_owner_uid}
                    or mode & 0o022):
                raise AuthorityError("A Docker socket parent is not protected.")
            if socket_group_gid is not None and index == len(parent_components) - 1:
                if (info.st_uid != socket_owner_uid or info.st_gid != socket_group_gid
                        or mode != 0o710):
                    raise AuthorityError("The daemon socket parent does not match its protected group policy.")
                library._require_no_acl(libc, descriptors[-1])
            else:
                library._require_no_acl(libc, descriptors[-1])
        info = os.stat(path.name, dir_fd=descriptors[-1], follow_symlinks=False)
        expected_mode = 0o600 if socket_group_gid is None else 0o660
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != socket_owner_uid
                or socket_group_gid is not None and info.st_gid != socket_group_gid
                or stat.S_IMODE(info.st_mode) != expected_mode):
            raise AuthorityError("The Docker socket owner, group, or mode is invalid.")
        _require_socket_no_acl(libc, path)
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.connect(str(path))
        from .host_daemon_lease import _peer_identity
        peer_uid, peer_pid = _peer_identity(connection)
        _require_socket_no_acl(libc, path)
        path_after = os.stat(path.name, dir_fd=descriptors[-1], follow_symlinks=False)
        if ((path_after.st_dev, path_after.st_ino, path_after.st_uid, path_after.st_gid,
             path_after.st_mode, path_after.st_ctime_ns)
                != (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
                    info.st_mode, info.st_ctime_ns)
                or peer_uid != expected_peer_uid
                or expected_peer_pid is not None and peer_pid != expected_peer_pid):
            raise AuthorityError("The Docker daemon socket identity or peer PID/UID changed.")
        return (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
                stat.S_IMODE(info.st_mode), str(info.st_ctime_ns), peer_uid, peer_pid)
    except OSError as exc:
        raise AuthorityError("The protected Docker daemon socket is unavailable.") from exc
    finally:
        if connection is not None:
            connection.close()
        for fd in reversed(descriptors):
            os.close(fd)


def _require_socket_no_acl(library, path):
    """Inspect the socket filesystem entry without following a symbolic link."""
    get_acl = getattr(library, "acl_get_link_np", None)
    if get_acl is None:
        raise AuthorityError("The host cannot inspect Docker socket ACLs.")
    get_acl.argtypes = [ctypes.c_char_p, ctypes.c_int]
    get_acl.restype = ctypes.c_void_p
    ctypes.set_errno(0)
    acl = get_acl(os.fsencode(path), 0x100)
    if acl:
        library.acl_free(acl)
        raise AuthorityError("The Docker socket cannot have an extended ACL.")
    if ctypes.get_errno() != errno.ENOENT:
        raise AuthorityError("The host could not inspect the Docker socket ACL.")


def _hash_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _kill_process(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as exc:
        raise AuthorityError("The Docker client process did not stop.") from exc

