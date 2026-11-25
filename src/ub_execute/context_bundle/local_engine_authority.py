"""Verify exact, pre-issued host launch and qualification receipts.

The returned value is not a process-pinning or containment capability. The
native supervisor cannot consume it until a trusted host bridge binds it to
an independently qualified process and endpoint.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePath
import platform
import subprocess
import sys

from .authority import _current_admission
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, freeze_json, sha256_bytes
from .local_authority import UnixSocketPlanningFreezeProvider

MODEL_ID = "mlx-community/embeddinggemma-2-bf16"
MODEL_REVISION = "1a4ffddb7905d3f63486748deabe091a01fb6201"
SOURCE_REVISION = "914f7f89142e33e77833254d9c9b90c3cef7303b"
WEIGHTS_SHA256 = "ffaf2604b011ad0634022529bac930a4f6a2feba22687d8d5890434d186b459c"
TOKENIZER_SHA256 = "4d777ef5bdc1aa36227abdfb77c3e49e7b9c892d16e1b6bda41c393504828be4"
ENGINE_REVISION = "472e4ec854dde3a8126862bba250a3316e4c7e8a"
_ENGINE_VERIFICATION_SEAL = object()


def _sha(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


@dataclass(frozen=True)
class EngineLaunchSpec:
    executable_path: str
    executable_sha256: str
    executable_max_bytes: int
    runtime_manifest_path: str
    runtime_manifest_sha256: str
    runtime_manifest_max_bytes: int
    model_directory: str
    scratch_directory: str
    sandbox_profile_path: str
    sandbox_profile_sha256: str
    sandbox_profile_max_bytes: int
    weights_max_bytes: int
    tokenizer_max_bytes: int
    qualification_report_sha256: str
    os_build: str
    architecture: str
    port: int
    max_batch: int
    startup_ms: int
    hash_ms: int
    stop_ms: int
    restart_limit: int
    native_library_sha256: str | None = None
    guard_executable_path: str | None = None
    guard_executable_sha256: str | None = None
    guard_executable_max_bytes: int | None = None

    def __post_init__(self):
        paths = (self.executable_path, self.runtime_manifest_path, self.model_directory,
                 self.scratch_directory, self.sandbox_profile_path)
        guard = (self.guard_executable_path, self.guard_executable_sha256, self.guard_executable_max_bytes)
        if guard != (None, None, None):
            if (not isinstance(guard[0], str) or not PurePath(guard[0]).is_absolute()
                    or ".." in PurePath(guard[0]).parts or "\0" in guard[0] or not _sha(guard[1])
                    or type(guard[2]) is not int or not 1 <= guard[2] <= 16 * 1024 * 1024):
                raise ValidationError("The engine guard needs an exact pinned executable.")
        if (any(not isinstance(path, str) or "\0" in path or not PurePath(path).is_absolute()
                or ".." in PurePath(path).parts
                for path in paths)
                or any(not _sha(value) for value in (self.executable_sha256, self.runtime_manifest_sha256,
                    self.sandbox_profile_sha256, self.qualification_report_sha256))
                or (self.native_library_sha256 is not None and not _sha(self.native_library_sha256))
                or not isinstance(self.os_build, str) or not self.os_build.strip()
                or self.architecture != "arm64" or type(self.port) is not int or not 1 <= self.port <= 65535
                or type(self.max_batch) is not int or not 1 <= self.max_batch <= 64
                or any(type(value) is not int or not 1 <= value <= limit for value, limit in (
                    (self.executable_max_bytes, 16 * 1024 * 1024),
                    (self.runtime_manifest_max_bytes, 8 * 1024 * 1024),
                    (self.sandbox_profile_max_bytes, 1024 * 1024),
                    (self.weights_max_bytes, 2 * 1024 * 1024 * 1024),
                    (self.tokenizer_max_bytes, 128 * 1024 * 1024)))
                or type(self.startup_ms) is not int or not 1 <= self.startup_ms <= 120000
                or type(self.hash_ms) is not int or not 1 <= self.hash_ms <= 120000
                or type(self.stop_ms) is not int or not 1 <= self.stop_ms <= 30000
                or type(self.restart_limit) is not int or not 1 <= self.restart_limit <= 8):
            raise ValidationError("Engine launch needs exact pinned paths, artifacts, host, and limits.")

    @property
    def sha256(self):
        fields = dict(self.__dict__)
        if fields["native_library_sha256"] is None:
            del fields["native_library_sha256"]
        if fields["guard_executable_path"] is None:
            for key in ("guard_executable_path", "guard_executable_sha256", "guard_executable_max_bytes"):
                del fields[key]
        return sha256_bytes(b"spec-relay/d18a-engine-launch/v1\0" + canonical_json({
            **fields, "model_id": MODEL_ID, "model_revision": MODEL_REVISION,
            "source_revision": SOURCE_REVISION, "weights_sha256": WEIGHTS_SHA256,
            "tokenizer_sha256": TOKENIZER_SHA256, "engine_revision": ENGINE_REVISION,
            "host": "127.0.0.1", "dimension": 768, "precision": "bf16",
            "max_tokens": 1600, "overflow_policy": "error", "containment": "D-18A",
        }))


@dataclass(frozen=True, init=False)
class VerifiedEngineLaunch:
    spec_sha256: str
    qualification_receipt_id: str
    launch_receipt_id: str
    principal_id: str
    issuer: str
    _seal: object

    def __init__(self, *args, **kwargs):
        raise AuthorityError("Only verified host receipts can establish launch evidence.")


def _check_receipt(provider, receipt, *, action, scope, spec, qualification_receipt_id=None):
    if not isinstance(receipt, Mapping):
        raise AuthorityError("A signed host receipt is required.")
    target = receipt.get("target")
    fields = {"action", "workflow_stream", "policy_sha256", "scope", "expected_parent_revision",
              "expected_state_head_sha256", "delegation_id", "delegation_version", "engine_spec_sha256",
              "qualification_report_sha256", "qualification_receipt_id", "qualification_status"}
    if (not isinstance(target, Mapping) or set(target) != fields or target.get("action") != action
            or tuple(target.get("scope", ())) != (scope,) or target.get("engine_spec_sha256") != spec.sha256
            or target.get("qualification_report_sha256") != spec.qualification_report_sha256
            or target.get("qualification_status") != "passed"
            or target.get("qualification_receipt_id") != qualification_receipt_id
            or not isinstance(receipt.get("operation_id"), str) or not receipt["operation_id"].strip()
            or not _sha(receipt.get("operation_sha256"))):
        raise AuthorityError("Host receipt does not bind the exact engine launch and qualification.")
    return _current_admission(provider, receipt, {**target, "operation_sha256": receipt["operation_sha256"]},
                              "read", receipt["operation_id"])


def verify_engine_launch(provider, spec, qualification_receipt, launch_receipt):
    """Verify current signed qualification and launch receipts without starting a process."""
    if not isinstance(provider, UnixSocketPlanningFreezeProvider) or not isinstance(spec, EngineLaunchSpec):
        raise ValidationError("Engine launch verification needs the local host and a typed specification.")
    if sys.platform != "darwin" or platform.machine() != spec.architecture:
        raise AuthorityError("The current host architecture does not match the launch specification.")
    try:
        result = subprocess.run(["/usr/bin/sw_vers", "-buildVersion"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=2, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise AuthorityError("The current macOS build could not be verified.") from exc
    if result.stdout.strip() != spec.os_build:
        raise AuthorityError("The current macOS build does not match the launch specification.")
    qualification_receipt = freeze_json(qualification_receipt)
    launch_receipt = freeze_json(launch_receipt)
    qualification = _check_receipt(provider, qualification_receipt, action="retrieval_engine_qualification",
        scope="retrieval:qualification:" + spec.sha256, spec=spec)
    launch = _check_receipt(provider, launch_receipt, action="retrieval_engine_launch",
        scope="retrieval:engine:" + spec.sha256, spec=spec,
        qualification_receipt_id=qualification_receipt.get("receipt_id"))
    if (qualification.principal_id, qualification.issuer) != (launch.principal_id, launch.issuer):
        raise AuthorityError("Qualification and launch receipts must share the host identity.")
    value = object.__new__(VerifiedEngineLaunch)
    for name, field in (("spec_sha256", spec.sha256), ("qualification_receipt_id", qualification.receipt_id),
                        ("launch_receipt_id", launch.receipt_id), ("principal_id", launch.principal_id),
                        ("issuer", launch.issuer), ("_seal", _ENGINE_VERIFICATION_SEAL)):
        object.__setattr__(value, name, field)
    return value


class EngineRunFence:
    """Hold exact qualification and launch receipts during one engine run.

    This host fence does not construct a native launch permit. The native
    supervisor must independently verify the signed lease and its generation.
    """

    def __init__(self, provider, spec, qualification_receipt, launch_receipt, run_receipt, *, generation,
                 profile, profile_receipt):
        if not isinstance(provider, UnixSocketPlanningFreezeProvider) or not isinstance(spec, EngineLaunchSpec):
            raise ValidationError("Engine fencing needs the local host and an exact specification.")
        if type(generation) is not int or generation < 1 or not isinstance(run_receipt, Mapping):
            raise ValidationError("Engine fencing needs a signed run receipt and generation.")
        from .retrieval import RetrievalProfileV1
        if not isinstance(profile, RetrievalProfileV1) or not isinstance(profile_receipt, Mapping):
            raise ValidationError("Engine fencing needs a signed retrieval profile.")
        self.provider, self.spec, self.generation = provider, spec, generation
        self.profile, self.profile_receipt = profile, freeze_json(profile_receipt)
        self.qualification_receipt = freeze_json(qualification_receipt)
        self.launch_receipt = freeze_json(launch_receipt)
        self.run_receipt = freeze_json(run_receipt)
        self.lease = None

    def __enter__(self):
        from .identity import context_identity_sha256
        from .local_retrieval_authority import index_dependency_digest
        verify_engine_launch(self.provider, self.spec, self.qualification_receipt, self.launch_receipt)
        from .local_retrieval_authority import LocalProfileAdmission
        LocalProfileAdmission(self.provider, self.profile_receipt).require_admitted(self.profile, str(self.generation))
        dependencies = sorted((self.qualification_receipt, self.launch_receipt, self.profile_receipt), key=lambda item: item["receipt_id"])
        dependency_sha = index_dependency_digest(dependencies)
        receipt = self.run_receipt
        target = receipt.get("target")
        fields = {"action", "workflow_stream", "policy_sha256", "scope", "expected_parent_revision",
                  "expected_state_head_sha256", "delegation_id", "delegation_version", "engine_spec_sha256",
                  "supervisor_generation", "dependency_receipts_sha256", "retrieval_profile_sha256",
                  "engine_run_id", "restart_limit"}
        if (not isinstance(target, Mapping) or set(target) != fields or target.get("action") != "retrieval_engine_run"
                or tuple(target.get("scope", ())) != ("retrieval:engine:" + self.spec.sha256,)
                or target.get("engine_spec_sha256") != self.spec.sha256
                or target.get("supervisor_generation") != self.generation
                or target.get("retrieval_profile_sha256") != self.profile.sha256
                or target.get("restart_limit") != self.spec.restart_limit
                or not isinstance(target.get("engine_run_id"), str) or not target["engine_run_id"].strip()
                or target.get("dependency_receipts_sha256") != dependency_sha
                or not isinstance(receipt.get("operation_id"), str) or not receipt["operation_id"].strip()
                or not _sha(receipt.get("operation_sha256"))):
            raise AuthorityError("The host run receipt does not bind this engine generation.")
        expected = {**target, "operation_sha256": receipt["operation_sha256"]}
        self.lease = self.provider.acquire_index_lease(receipt, expected,
            operation_id=receipt["operation_id"], dependencies=dependencies)
        try:
            valid = (self.lease.get("operation_kind") == "retrieval_engine_run"
                and self.lease.get("operation_id") == receipt["operation_id"]
                and self.lease.get("receipt_id") == receipt["receipt_id"]
                and self.lease.get("operation_sha256") == receipt["operation_sha256"]
                and self.lease.get("target_sha256") == context_identity_sha256("authority_target", dict(target))
                and self.lease.get("dependency_receipts_sha256") == dependency_sha
                and self.check())
            if not valid:
                raise AuthorityError("The host did not hold the exact engine lease.")
        except BaseException:
            try: self.provider.release_operation_lease(self.lease, status="released", event_sha256=None)
            finally: self.lease = None
            raise
        return self

    def check(self):
        return self.lease is not None and self.provider.check_operation_lease(self.lease)

    def renew(self):
        if self.lease is None:
            raise AuthorityError("The engine lease is not held.")
        previous = self.lease
        renewed = self.provider.renew_engine_lease(previous)
        immutable = set(previous) - {"expires_at", "signature"}
        if (set(renewed) != set(previous) or any(renewed.get(key) != previous.get(key) for key in immutable)
                or type(renewed.get("expires_at")) not in {int, float}
                or renewed["expires_at"] <= previous["expires_at"]
                or not self.provider.check_operation_lease(renewed)):
            raise AuthorityError("The renewed engine lease does not match the held operation.")
        self.lease = renewed
        return renewed

    def __exit__(self, exc_type, exc, traceback):
        try:
            if self.lease is not None:
                try:
                    if exc_type is None and not self.check():
                        raise AuthorityError("The engine lease ended before the operation completed.")
                finally:
                    self.provider.release_operation_lease(self.lease, status="released", event_sha256=None)
        finally:
            self.lease = None
        return False
