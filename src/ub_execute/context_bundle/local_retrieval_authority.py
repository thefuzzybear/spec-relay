"""Exact source-read capabilities backed by the local authority service.

The host supplies receipts issued under its signed delegation policy. This
adapter never creates or extends authorization from an index request.
"""

from collections.abc import Mapping
from types import MappingProxyType

from .authority import _current_admission
from .errors import AuthorityError, ValidationError
from .identity import RecordRef, canonical_json, context_identity_sha256, freeze_json, sha256_bytes
from .local_authority import UnixSocketPlanningFreezeProvider
from .retrieval import IndexInputV1, RetrievalNamespaceV1


def _namespace(namespace):
    if not isinstance(namespace, RetrievalNamespaceV1):
        raise ValidationError("Source capability needs an exact retrieval namespace.")
    return {"project_id": namespace.project_id, "bundle_id": namespace.bundle_id,
            "run_id": namespace.run_id, "baseline_sha256": namespace.baseline_sha256,
            "overlay_sha256": namespace.overlay_sha256}


def source_view_digest(namespace, baseline_ref, planning_stream, history_stream):
    if (not isinstance(baseline_ref, RecordRef) or baseline_ref.kind != "repository_baseline"
            or not isinstance(planning_stream, str) or not planning_stream.strip()
            or not isinstance(history_stream, str) or not history_stream.strip()):
        raise ValidationError("Source view needs the exact baseline and stream identities.")
    return sha256_bytes(b"spec-relay/index-source-view/v1\0" + canonical_json({
        "namespace": _namespace(namespace), "baseline_ref": baseline_ref.to_mapping(),
        "planning_stream": planning_stream, "history_stream": history_stream,
    }))


def index_source_digest(item):
    if not isinstance(item, IndexInputV1):
        raise ValidationError("Source capability needs a typed index input.")
    return sha256_bytes(b"spec-relay/index-source/v1\0" + canonical_json({
        "namespace": _namespace(item.namespace), "ref": item.ref.to_mapping(),
        "source_revision": item.source_revision, "source_state": item.source_state,
        "authority": item.authority, "source_anchor": item.source_anchor,
        "content_sha256": sha256_bytes(item.text.encode("utf-8")), "exact_keys": list(item.exact_keys),
    }))


def capability_scope(kind, digest):
    if (kind not in {"view", "source", "source_set"} or not isinstance(digest, str) or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)):
        raise ValidationError("Source capability scope needs a supported kind and full digest.")
    return f"retrieval:{kind}:{digest}"


def index_source_set_digest(members):
    """Bind an exact sorted set of source digests to one host capability."""
    if (not isinstance(members, (list, tuple)) or not 1 <= len(members) <= 4096
            or any(not isinstance(value, str) or len(value) != 64
                   or any(char not in "0123456789abcdef" for char in value) for value in members)
            or list(members) != sorted(set(members))):
        raise ValidationError("Source sets need unique sorted source digests.")
    return sha256_bytes(b"spec-relay/index-source-set/v1\0" + canonical_json({"members": list(members)}))


class LocalSourceReadPolicy:
    """Verify pre-issued, revocable host receipts for exact source reads.

    A separate host index lease must fence delegation and source approval
    changes until index publication. This policy supplies no such lease.
    """

    def __init__(self, provider, receipts, *, approval_receipts=(), source_sets=None):
        if not isinstance(provider, UnixSocketPlanningFreezeProvider) or not isinstance(receipts, Mapping):
            raise ValidationError("Source reads need the composed local authority provider and receipts.")
        if (not isinstance(approval_receipts, (tuple, list))
                or len(receipts) + len(approval_receipts) > 4097):
            raise ValidationError("Source capability count exceeds the host limit.")
        encoded = [canonical_json(value) for value in (*receipts.values(), *approval_receipts)]
        if any(len(value) > 65536 for value in encoded) or sum(map(len, encoded)) > 1024 * 1024:
            raise ValidationError("Source capabilities exceed the host byte limit.")
        self.approval_receipts = tuple(freeze_json(value) for value in approval_receipts)
        if any(not isinstance(value, Mapping) for value in self.approval_receipts):
            raise ValidationError("Source approval dependencies need signed receipt objects.")
        self.provider = provider
        self.receipts = MappingProxyType({key: freeze_json(value) for key, value in receipts.items()})
        if any(not isinstance(key, str) or not isinstance(value, Mapping) for key, value in self.receipts.items()):
            raise ValidationError("Source capabilities must map exact scopes to signed receipts.")
        sets = {} if source_sets is None else source_sets
        if not isinstance(sets, Mapping) or len(sets) > 256 or len(canonical_json(sets)) > 1024 * 1024:
            raise ValidationError("Source sets exceed the host limit.")
        members_by_digest = {}
        for digest, members in sets.items():
            if index_source_set_digest(members) != digest or capability_scope("source_set", digest) not in self.receipts:
                raise AuthorityError("The source set needs its exact signed capability.")
            for member in members:
                if member in members_by_digest:
                    raise ValidationError("Source sets cannot overlap.")
                members_by_digest[member] = digest
                if len(members_by_digest) > 4096:
                    raise ValidationError("Source set members exceed the host limit.")
        self.source_sets = MappingProxyType(members_by_digest)

    def _require(self, kind, digest):
        scope = capability_scope(kind, digest)
        receipt = self.receipts.get(scope)
        if receipt is None:
            raise AuthorityError("No host receipt authorizes the exact source scope.")
        target = receipt.get("target")
        expected_fields = {"action", "workflow_stream", "policy_sha256", "scope",
            "expected_parent_revision", "expected_state_head_sha256", "delegation_id",
            "delegation_version", "source_scope_sha256", "source_scope_kind"}
        if (not isinstance(target, Mapping) or set(target) != expected_fields
                or target.get("action") != "retrieval_source_read" or tuple(target.get("scope", ())) != (scope,)
                or target.get("source_scope_sha256") != digest or target.get("source_scope_kind") != kind
                or not isinstance(receipt.get("operation_id"), str) or not receipt["operation_id"].strip()
                or not isinstance(receipt.get("operation_sha256"), str)):
            raise AuthorityError("The signed receipt does not bind the exact source scope.")
        expected = {**target, "operation_sha256": receipt["operation_sha256"]}
        _current_admission(self.provider, receipt, expected, "read", receipt["operation_id"])
        return True

    def dependency_receipts(self):
        values = list(self.receipts.values()) + list(self.approval_receipts)
        by_id = {}
        for receipt in values:
            receipt_id = receipt.get("receipt_id")
            if not isinstance(receipt_id, str) or not receipt_id or receipt_id in by_id:
                raise AuthorityError("Source dependencies need unique signed receipt identities.")
            by_id[receipt_id] = receipt
        return tuple(by_id[key] for key in sorted(by_id))

    def require_plan_dependencies(self, freeze):
        intent = freeze.get("operation_intent")
        dependencies = intent.get("source_dependencies") if isinstance(intent, Mapping) else None
        if (not isinstance(dependencies, list)
                or any(not isinstance(item, Mapping) or not isinstance(item.get("receipt_id"), str)
                       for item in dependencies)):
            raise AuthorityError("The frozen plan lacks exact source dependency evidence.")
        host = self.provider.planning_freeze_dependencies(freeze.get("idempotency_key"), freeze.get("receipt_id"))
        if (host.get("dependencies") != dependencies
                or host.get("dependency_set_sha256") != intent.get("dependency_set_sha256")):
            raise AuthorityError("The host freeze fence differs from retained source dependencies.")
        required = {freeze.get("receipt_id")} | {item["receipt_id"] for item in dependencies}
        available = {item.get("receipt_id"): item for item in self.approval_receipts}
        if None in required or not required.issubset(available):
            raise AuthorityError("Source policy does not retain every frozen approval receipt.")
        for receipt_id in required:
            self.provider.verify_receipt(available[receipt_id])

    def require_source_view(self, namespace, baseline_ref, planning_stream, history_stream):
        return self._require("view", source_view_digest(namespace, baseline_ref, planning_stream, history_stream))

    def require_indexable(self, item):
        self.require_indexable_batch((item,))

    def require_indexable_batch(self, items):
        capabilities = set()
        for item in items:
            digest = index_source_digest(item)
            if capability_scope("source", digest) in self.receipts:
                capabilities.add(("source", digest))
            elif digest in self.source_sets:
                capabilities.add(("source_set", self.source_sets[digest]))
            else:
                raise AuthorityError("No host receipt authorizes the exact source scope.")
        for kind, digest in sorted(capabilities):
            self._require(kind, digest)



class LocalProfileAdmission:
    """Recheck a pre-issued host receipt for one exact retrieval profile."""

    def __init__(self, provider, receipt):
        if not isinstance(provider, UnixSocketPlanningFreezeProvider) or not isinstance(receipt, Mapping):
            raise ValidationError("Profile admission needs the local provider and a signed receipt.")
        self.provider, self.receipt = provider, freeze_json(receipt)

    def require_admitted(self, profile, generation_id):
        from .retrieval import RetrievalProfileV1
        if (not isinstance(profile, RetrievalProfileV1) or not isinstance(generation_id, str)
                or not generation_id.strip()):
            raise AuthorityError("Profile admission needs an exact profile and generation.")
        target = self.receipt.get("target")
        if (not isinstance(target, Mapping) or target.get("action") != "retrieval_profile_admission"
                or tuple(target.get("scope", ())) != ("retrieval:profile:" + profile.sha256,)
                or target.get("profile_sha256") != profile.sha256
                or not isinstance(self.receipt.get("operation_id"), str)
                or not isinstance(self.receipt.get("operation_sha256"), str)):
            raise AuthorityError("The host receipt does not admit this exact profile.")
        expected = {**target, "operation_sha256": self.receipt["operation_sha256"]}
        _current_admission(self.provider, self.receipt, expected, "read", self.receipt["operation_id"])


def index_build_digest(request, profile, *, lexical_only=False):
    from .retrieval import IndexBuildRequestV1, RetrievalProfileV1
    if not isinstance(request, IndexBuildRequestV1) or not isinstance(profile, RetrievalProfileV1):
        raise ValidationError("Index authority needs an exact request and profile.")
    if type(lexical_only) is not bool:
        raise ValidationError("Index build mode must be explicit.")
    body = {
        "namespace": _namespace(request.namespace), "source_refs": [item.to_mapping() for item in request.source_refs],
        "expected_active_generation": request.expected_active_generation, "profile_sha256": profile.sha256,
    }
    if lexical_only:
        body["build_mode"] = "lexical_only"
    return sha256_bytes(b"spec-relay/index-build-request/v1\0" + canonical_json(body))


def index_dependency_digest(receipts):
    ids = [item.get("receipt_id") for item in receipts]
    if any(not isinstance(item, str) or not item for item in ids) or ids != sorted(set(ids)):
        raise ValidationError("Index dependencies need unique sorted receipt IDs.")
    return sha256_bytes(b"spec-relay/index-receipt-dependencies/v1\0" + canonical_json(ids))


class LocalIndexBuildAuthority:
    """Hold signed source dependencies until an exact index outcome is durable.

    The host supplies the build receipt, source receipts, and a private lock
    directory. A failed recovery keeps the provider fence held.
    """

    def __init__(self, provider, index, source_policy, build_receipt, lock_directory, *, lexical_only=False):
        from pathlib import Path
        from .retrieval import SQLiteRetrievalIndex
        if (not isinstance(provider, UnixSocketPlanningFreezeProvider)
                or not isinstance(index, SQLiteRetrievalIndex)
                or not isinstance(source_policy, LocalSourceReadPolicy)
                or source_policy.provider is not provider or not isinstance(build_receipt, Mapping)):
            raise ValidationError("Index fencing needs the local provider, index, and source policy.")
        self.provider, self.index, self.source_policy = provider, index, source_policy
        self.receipt, self.lock_directory = freeze_json(build_receipt), Path(lock_directory)
        if type(lexical_only) is not bool:
            raise ValidationError("Index build mode must be explicit.")
        self.lexical_only = lexical_only

    def _request_digest(self, request, profile):
        return index_build_digest(request, profile, lexical_only=self.lexical_only)

    def _binding(self, request, profile):
        digest = self._request_digest(request, profile)
        dependencies = self.source_policy.dependency_receipts()
        if (not any(item.get("action") == "planning_freeze" for item in dependencies)
                or not any(item.get("target", {}).get("source_scope_kind") == "view" for item in dependencies)
                or not any(item.get("target", {}).get("source_scope_kind") in {"source", "source_set"} for item in dependencies)
                or not any(item.get("action") == "retrieval_profile_admission"
                           and item.get("target", {}).get("profile_sha256") == profile.sha256
                           for item in dependencies)):
            raise AuthorityError("Index fencing needs exact plan, source, and profile admission receipts.")
        dependency_sha = index_dependency_digest(dependencies)
        target = self.receipt.get("target")
        fields = {"action", "workflow_stream", "policy_sha256", "scope", "expected_parent_revision",
                  "expected_state_head_sha256", "delegation_id", "delegation_version",
                  "index_request_sha256", "dependency_receipts_sha256"}
        scope = "retrieval:index:" + digest
        if (not isinstance(target, Mapping) or set(target) != fields or target.get("action") != "retrieval_index_build"
                or tuple(target.get("scope", ())) != (scope,) or target.get("index_request_sha256") != digest
                or target.get("dependency_receipts_sha256") != dependency_sha
                or not isinstance(self.receipt.get("operation_id"), str) or not self.receipt["operation_id"].strip()
                or not isinstance(self.receipt.get("operation_sha256"), str)):
            raise AuthorityError("The host receipt does not bind this exact index request and dependencies.")
        return digest, dependencies

    def validate_composition(self, writer, input_authority, source_loader, admission):
        from .index_sources import RepositoryIndexSourceLoader
        if (writer is not self.index or input_authority is not source_loader
                or not isinstance(source_loader, RepositoryIndexSourceLoader)
                or source_loader.source_policy is not self.source_policy
                or not isinstance(admission, LocalProfileAdmission) or admission.provider is not self.provider
                or admission.receipt not in self.source_policy.approval_receipts):
            raise AuthorityError("The index fence must bind its exact writer, source policy, and profile receipt.")

    def authorize_index(self, request, profile):
        digest, dependencies = self._binding(request, profile)
        return _LocalIndexLease(self, request, profile, digest, dependencies)

    def recover(self, request, profile):
        digest, dependencies = self._binding(request, profile)
        lease = _LocalIndexLease(self, request, profile, digest, dependencies)
        lease._acquire_lock()
        try:
            saved = self.provider.recover_operation_lease(self.receipt["operation_id"])
            if saved.get("status") not in {"held", "committed", "aborted"}:
                raise AuthorityError("The host has no exact index lease to recover.")
            lease._validate_saved(saved.get("lease"))
            self.provider.verify_operation_recovery_receipt(self.receipt, saved["lease"])
            result = self.index.reconcile_fenced_operation(self.receipt["operation_id"], digest)
            if saved["status"] == "held":
                self.provider.release_operation_lease(saved["lease"], status=result["status"],
                                                      event_sha256=result["event_sha256"])
            elif (saved["status"], saved.get("event_sha256")) != (result["status"], result["event_sha256"]):
                raise AuthorityError("The host and index disagree on the exact publication outcome.")
            return result
        finally:
            lease._release_lock()


class _LocalIndexLease:
    lease_guarantee = "through_publish"

    def __init__(self, owner, request, profile, digest, dependencies):
        self.owner, self.request, self.profile = owner, request, profile
        self.digest, self.dependencies = digest, dependencies
        self.operation_binding = (owner.receipt["operation_id"], digest)
        self.host_lease = None
        self.lock_fd = None

    def _acquire_lock(self):
        import fcntl
        import os
        import stat
        directory = self.owner.lock_directory
        index_parent = self.owner.index.path.parent.lstat()
        index_file = self.owner.index.path.lstat()
        if (not stat.S_ISDIR(index_parent.st_mode) or index_parent.st_uid != os.geteuid()
                or stat.S_IMODE(index_parent.st_mode) & 0o077
                or not stat.S_ISREG(index_file.st_mode) or index_file.st_uid != os.geteuid()
                or index_file.st_nlink != 1):
            raise AuthorityError("The index must be an owner-only host database without links.")
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise AuthorityError("Index lock directory must be owner-only and not a symlink.")
        dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            name = sha256_bytes(self.operation_binding[0].encode("utf-8")) + ".lock"
            fd = os.open(name, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) & 0o077 or info.st_nlink != 1):
                raise AuthorityError("Index operation lock must be an owner-only regular file.")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except Exception:
            os.close(fd)
            raise AuthorityError("The exact index operation is active or its lock is invalid.")
        self.lock_fd = fd

    def _release_lock(self):
        import os
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None

    def _validate_saved(self, lease):
        target = self.owner.receipt["target"]
        if (not isinstance(lease, Mapping) or lease.get("operation_id") != self.operation_binding[0]
                or lease.get("receipt_id") != self.owner.receipt["receipt_id"]
                or lease.get("operation_sha256") != self.owner.receipt["operation_sha256"]
                or lease.get("dependency_receipts_sha256") != index_dependency_digest(self.dependencies)
                or lease.get("target_sha256") != context_identity_sha256("authority_target", target)):
            raise AuthorityError("The host lease does not bind the exact index operation.")

    def __enter__(self):
        self._acquire_lock()
        try:
            receipt = self.owner.receipt
            expected = {**receipt["target"], "operation_sha256": receipt["operation_sha256"]}
            self.host_lease = self.owner.provider.acquire_index_lease(receipt, expected,
                operation_id=self.operation_binding[0], dependencies=self.dependencies)
            self._validate_saved(self.host_lease)
            if not self.check(self.request, self.profile):
                raise AuthorityError("The exact index lease is not current.")
            return self
        except BaseException:
            self._release_lock()
            raise

    def check(self, request, profile):
        return (self.lock_fd is not None and request == self.request and profile == self.profile
                and self.host_lease is not None and self.owner.provider.check_operation_lease(self.host_lease))

    def __exit__(self, exc_type, exc, tb):
        try:
            outcome = self.owner.index.reconcile_fenced_operation(*self.operation_binding)
            self.owner.provider.release_operation_lease(self.host_lease, status=outcome["status"],
                                                         event_sha256=outcome["event_sha256"])
        finally:
            self._release_lock()
        if exc_type is None and outcome["status"] != "committed":
            raise AuthorityError("Index publication did not produce a committed outcome.")
        return False


def retrieval_query_digest(namespace, generation_id, profile_sha256, modes, max_candidates):
    """Bind a query capability to one generation, profile, and resource limit."""
    if (not isinstance(generation_id, str) or not generation_id.strip()
            or not isinstance(profile_sha256, str) or len(profile_sha256) != 64
            or any(char not in "0123456789abcdef" for char in profile_sha256)
            or not isinstance(modes, (tuple, list)) or not modes
            or list(modes) != sorted(set(modes))
            or not set(modes).issubset({"dense", "exact", "fts5", "graph"})
            or type(max_candidates) is not int or not 1 <= max_candidates <= 100000):
        raise ValidationError("Query authority needs exact bounded retrieval claims.")
    return sha256_bytes(b"spec-relay/retrieval-query/v1\0" + canonical_json({
        "namespace": _namespace(namespace), "generation_id": generation_id,
        "profile_sha256": profile_sha256, "modes": list(modes), "max_candidates": max_candidates,
    }))


class LocalRetrievalAuthorizer:
    """Admit bounded queries only under an exact current signed host receipt."""

    def __init__(self, provider, receipt, *, namespace, generation_id, profile, modes, max_candidates):
        from .retrieval import RetrievalProfileV1
        if not isinstance(provider, UnixSocketPlanningFreezeProvider) or not isinstance(receipt, Mapping):
            raise ValidationError("Query authority needs the local host and a signed receipt.")
        if not isinstance(profile, RetrievalProfileV1) or type(max_candidates) is not int or max_candidates > profile.max_candidate_records:
            raise ValidationError("Query authority needs a matching bounded retrieval profile.")
        self.provider, self.receipt = provider, freeze_json(receipt)
        self.namespace, self.generation_id, self.profile = namespace, generation_id, profile
        self.modes, self.max_candidates = tuple(modes), max_candidates
        self.digest = retrieval_query_digest(namespace, generation_id, profile.sha256, self.modes, max_candidates)

    def authorize(self, request):
        import time
        from .retrieval import RetrievalPermitV1, RetrievalRequestV1
        if (not isinstance(request, RetrievalRequestV1) or request.namespace != self.namespace
                or request.generation_id != self.generation_id):
            raise AuthorityError("Query authority does not cover this namespace and generation.")
        target = self.receipt.get("target")
        fields = {"action", "workflow_stream", "policy_sha256", "scope", "expected_parent_revision",
                  "expected_state_head_sha256", "delegation_id", "delegation_version", "query_policy_sha256"}
        if (not isinstance(target, Mapping) or set(target) != fields
                or target.get("action") != "retrieval_query"
                or tuple(target.get("scope", ())) != ("retrieval:query:" + self.digest,)
                or target.get("query_policy_sha256") != self.digest
                or not isinstance(self.receipt.get("operation_id"), str)
                or not isinstance(self.receipt.get("operation_sha256"), str)):
            raise AuthorityError("The host receipt does not bind the exact query policy.")
        admission = _current_admission(self.provider, self.receipt,
            {**target, "operation_sha256": self.receipt["operation_sha256"]}, "read", self.receipt["operation_id"])
        remaining = admission.expires_at - time.time()
        if remaining <= 0:
            raise AuthorityError("The query authority has expired.")
        return RetrievalPermitV1(self.namespace, self.generation_id, frozenset(self.modes),
                                 self.max_candidates, time.monotonic() + remaining)
