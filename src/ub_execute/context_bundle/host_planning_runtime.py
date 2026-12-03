"""Compose a host-owned planning store with genesis admission.

This composition must be the writer for its planning store. It rebuilds the
frozen plan from that store and holds the protected workspace lease through
the event commit. It does not admit task lifecycle events.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import stat

from .authority import SourceApprovalDependency, authority_operation_sha256
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, frozen_bundle_sha256, sha256_bytes
from .planning import PlanningEventStore
from .protected_workspace import _libc, _require_no_acl


class HostPlanningRuntimeComposition:
    """Own a protected Runtime store and admit genesis from its frozen plan."""

    def __init__(self, runtime, run_host):
        if (not callable(getattr(run_host, "admit_run_start", None))
                or runtime.context_task_lifecycle_host is not None):
            raise AuthorityError("Host planning composition needs a run workspace host and no unverified task host.")
        self.runtime = runtime
        self.run_host = run_host
        self._root_identity = None
        self._database_identities = {}
        self._protect_and_pin_state()
        db_path = runtime.store.root / "context-bundles.sqlite3"
        existed = db_path.exists()
        self.authority = runtime._context_planning_store()
        if not existed:
            os.chmod(db_path, 0o600)
        self._protect_and_pin_state()

    @classmethod
    def compose(cls, state, *, config_path, config_sha256, run_host):
        """Create a host Runtime from pinned authority config and private state."""
        from .host_config import compose_host_runtime

        root = _prepare_state_root(state)
        state_db = root / "state.sqlite3"
        state_db_existed = state_db.exists()
        runtime = compose_host_runtime(root, False, config_path=config_path,
                                       config_sha256=config_sha256,
                                       context_run_host=run_host,
                                       context_task_lifecycle_host=None)
        if not state_db_existed:
            os.chmod(state_db, 0o600)
        return cls(runtime, run_host)

    @classmethod
    def compose_configured(cls, state, *, config_path, config_sha256):
        """Create a planning host with its configured verified run workspace."""
        from .host_config import compose_host_runtime
        from .run_workspace_host import ProtectedRunWorkspaceHost

        root = _prepare_state_root(state)
        state_db = root / "state.sqlite3"
        state_db_existed = state_db.exists()
        bundle_db = root / "context-bundles.sqlite3"
        try:
            fd = os.open(bundle_db, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        _check_private_file(bundle_db)
        runtime = compose_host_runtime(root, False, config_path=config_path, config_sha256=config_sha256)
        if not state_db_existed:
            os.chmod(state_db, 0o600)
        if not isinstance(runtime.context_run_host, ProtectedRunWorkspaceHost):
            raise AuthorityError("The host configuration needs a protected run workspace.")
        return cls(runtime, runtime.context_run_host)

    @property
    def event_store_path(self):
        self._check_state()
        return self.authority._store.path

    def create_event_commit_service(self, *, signer, verifier, receipt_revoked,
                                    service_uid=None):
        """Create the event service over this exact host-owned planning store."""
        self._check_state()
        from .host_event_commit import HostContextEventCommitService
        return HostContextEventCommitService(
            self.authority._store.path, self.authority, signer=signer, verifier=verifier,
            receipt_revoked=receipt_revoked, admit_event=self.admit_event,
            service_uid=service_uid,
        )

    @contextmanager
    def admit_event(self, *, event_type, receipt, target, payload, operation_id,
                    operation_receipts):
        """Admit genesis from host state. Reject all task events."""
        self._check_state()
        if event_type != "runtime_initialized":
            raise AuthorityError("Host planning composition does not admit task lifecycle events.")
        if not isinstance(payload, dict) or not isinstance(operation_receipts, tuple):
            raise AuthorityError("Genesis admission needs an exact event and dependency receipt set.")
        run_id, project_id = payload.get("run_id"), payload.get("project_id")
        if not isinstance(run_id, str) or not isinstance(project_id, str):
            raise AuthorityError("Genesis admission needs its exact run and project IDs.")
        plan, envelope, expected_dependencies = self._resolve_frozen_publication(operation_receipts)
        if tuple(operation_receipts) != expected_dependencies:
            raise AuthorityError("Genesis dependencies differ from the host freeze inventory.")
        if (payload.get("approved_bundle_sha256") != envelope["identity"]["review_content_sha256"]
                or payload.get("frozen_bundle_sha256") != envelope["identity"]["derived_envelope_sha256"]
                or payload.get("freeze_event_sha256") != envelope["identity"]["freeze_event_sha256"]
                or payload.get("publication_event_sha256") != envelope["publication_event_sha256"]):
            raise AuthorityError("Genesis payload differs from the host frozen publication.")
        target = self._target_for_genesis(target, payload, envelope)

        with self.run_host.admit_run_start(run_id, project_id, envelope) as workspace_lease:
            if (getattr(workspace_lease, "guarantee", None) != "through_commit"
                    or not callable(getattr(workspace_lease, "current", None))
                    or workspace_lease.current() is not True):
                raise AuthorityError("The host did not hold a current through-commit workspace lease.")
            baseline = self._inspect_workspace(workspace_lease, plan)
            expected_payload = {
                "schema": "context-run-initialized-v1", "project_id": project_id,
                "run_id": run_id, "baseline_sha256": baseline["baseline_sha256"],
                "starting_tree_sha256": baseline["starting_tree_sha256"],
                "baseline_git_sha": baseline["head_commit"],
                "git_object_format": baseline["object_format"],
                "capture_gaps": baseline["capture_gaps"],
                "approved_bundle_sha256": envelope["identity"]["review_content_sha256"],
                "frozen_bundle_sha256": envelope["identity"]["derived_envelope_sha256"],
                "freeze_event_sha256": envelope["identity"]["freeze_event_sha256"],
                "publication_event_sha256": envelope["publication_event_sha256"],
            }
            if payload != expected_payload:
                raise AuthorityError("Genesis payload differs from the host workspace and frozen plan.")
            expected_operation = authority_operation_sha256(target, event_type, expected_payload)
            if (receipt.get("target") != target.to_claim()
                    or receipt.get("operation_id") != operation_id
                    or receipt.get("operation_sha256") != expected_operation):
                raise AuthorityError("Genesis receipt does not bind the exact host-derived event.")

            lease = _GenesisAdmissionLease(
                self, workspace_lease, plan, envelope, operation_receipts,
                expected_payload, target, receipt, operation_id,
            )
            try:
                yield lease
            finally:
                lease.close()

    def _resolve_frozen_publication(self, operation_receipts):
        from .public_frozen import _check_freeze_admission
        from .public_planning import _target

        if not operation_receipts or any(not isinstance(item, dict) for item in operation_receipts):
            raise AuthorityError("Genesis needs exact signed freeze, source, and publication receipts.")
        freezes = [item for item in operation_receipts if item.get("action") == "planning_freeze"]
        publications = [item for item in operation_receipts
                        if item.get("action") == "context_frozen_bundle_publish"]
        if len(freezes) != 1 or len(publications) != 1:
            raise AuthorityError("Genesis needs one exact freeze and publication receipt.")
        freeze_receipt = freezes[0]
        freeze_target = _target(freeze_receipt.get("target"))
        plan_stream = freeze_target.workflow_stream
        planning = PlanningEventStore(self.authority, plan_stream)
        state = planning.state()
        plan = self.runtime._context_planning_snapshot(plan_stream)
        if (not state.frozen
                or plan.review_content_sha256 != freeze_target.target_record_ref.content_sha256
                or freeze_target.report_set_sha256 != state.report_set_sha256
                or freeze_target.graph_binding_sha256 != plan.foundation.strict_graph_sha256
                or freeze_target.policy_sha256 != getattr(self.runtime, "context_planning_authority_policy", None)):
            raise AuthorityError("The host planning store does not contain the exact frozen plan.")
        rows = self.authority._store.bounded_authority_transitions(
            plan_stream, max_rows=1024, max_bytes=64 * 1024 * 1024,
        )
        freezes_saved = [row for row in rows if row["receipt_id"] == freeze_receipt.get("receipt_id")]
        if len(freezes_saved) != 1:
            raise AuthorityError("The host planning store lacks the exact freeze transition.")
        freeze = freezes_saved[0]
        events = self.authority._store.events(plan_stream)
        freeze_events = [event for event in events if event["event_sha256"] == freeze["event_sha256"]]
        if (len(freeze_events) != 1 or freeze["receipt"] != freeze_receipt
                or freeze["target"] != freeze_target.to_claim()
                or freeze_events[0]["event_type"] != "planning_freeze"
                or freeze["receipt"].get("operation_sha256")
                != authority_operation_sha256(freeze_target, "planning_freeze", freeze_events[0]["payload"])):
            raise AuthorityError("The retained freeze does not authenticate the current plan.")
        _check_freeze_admission(self.authority, freeze, freeze_target)
        inventory = freeze.get("operation_intent", {}).get("source_dependencies")
        provider = self.authority._host_verifier
        host_dependencies = getattr(provider, "planning_freeze_dependencies", None)
        if not isinstance(inventory, list) or not callable(host_dependencies):
            raise AuthorityError("The host cannot verify the exact freeze source inventory.")
        host_inventory = host_dependencies(freeze["idempotency_key"], freeze["receipt_id"])
        if (not isinstance(host_inventory, dict) or host_inventory.get("dependencies") != inventory
                or host_inventory.get("dependency_set_sha256")
                != freeze.get("operation_intent", {}).get("dependency_set_sha256")):
            raise AuthorityError("The host source inventory differs from the retained freeze.")
        parsed = [SourceApprovalDependency.from_mapping(item) for item in inventory]
        if ({item.source_ref for item in parsed} != set(freeze_target.source_record_refs)
                or len(parsed) != len(freeze_target.source_record_refs)):
            raise AuthorityError("The freeze inventory differs from the frozen plan sources.")
        source_receipts = []
        for dependency in parsed:
            source_rows = self.authority._store.bounded_authority_transitions(
                dependency.event_stream, max_rows=1024, max_bytes=64 * 1024 * 1024,
            )
            matches = [row for row in source_rows
                       if row["event_sha256"] == dependency.event_sha256
                       and row["receipt_id"] == dependency.receipt_id
                       and row["event_revision"] == dependency.event_revision]
            if len(matches) != 1:
                raise AuthorityError("The host planning store lacks an exact source approval.")
            source = matches[0]
            source_target = _target(source["target"])
            source_events = self.authority._store.events(dependency.event_stream)
            source_event = [row for row in source_events if row["event_sha256"] == dependency.event_sha256]
            if (len(source_event) != 1 or source_target.action != "source_approval"
                    or source["receipt"].get("operation_sha256")
                    != authority_operation_sha256(source_target, source_event[0]["event_type"], source_event[0]["payload"])):
                raise AuthorityError("A retained source approval differs from its signed receipt.")
            self.authority.verify(source["receipt"], source_target,
                                  idempotency_key=source["idempotency_key"])
            source_receipts.append(source["receipt"])

        identity = self._identity_from_freeze(state, plan, freeze_target, freeze_events[0])
        publication_stream = "context-frozen-envelope:" + identity["derived_envelope_sha256"]
        publication_receipt = publications[0]
        pub_rows = self.authority._store.bounded_authority_transitions(
            publication_stream, max_rows=2, max_bytes=2 * 1024 * 1024,
        )
        pub_events = self.authority._store.events(publication_stream)
        pub_matches = [row for row in pub_rows if row["receipt_id"] == publication_receipt.get("receipt_id")]
        if len(pub_matches) != 1 or len(pub_events) != 1:
            raise AuthorityError("The host planning store lacks the exact publication transition.")
        publication = pub_matches[0]
        publication_target = _target(publication["target"])
        event = pub_events[0]
        artifact = event["payload"].get("artifact")
        if (publication["receipt"] != publication_receipt
                or event["event_type"] != "frozen_envelope_published"
                or event["payload"].get("identity") != identity
                or publication_target.action != "context_frozen_bundle_publish"
                or publication_target.workflow_stream != publication_stream
                or publication_target.target_record_ref != freeze_target.target_record_ref
                or publication_target.source_record_refs != freeze_target.source_record_refs
                or publication_target.graph_binding_sha256 != freeze_target.graph_binding_sha256
                or publication_target.report_set_sha256 != state.report_set_sha256
                or publication_target.policy_sha256 != freeze_target.policy_sha256
                or publication_target.scope != ("context:frozen-publish:" + artifact.get("digest", ""),)
                or publication_target.expected_parent_revision != 0
                or publication_target.expected_state_head_sha256 is not None
                or publication["receipt"].get("operation_sha256")
                != authority_operation_sha256(publication_target, event["event_type"], event["payload"])
                or not isinstance(artifact, dict)
                or set(artifact) != {"digest", "media_type", "byte_length"}):
            raise AuthorityError("The host publication differs from its exact frozen identity.")
        raw = canonical_json({"schema": "frozen-envelope-v1", "identity": identity})
        if (artifact != {"digest": sha256_bytes(raw), "media_type": "application/json",
                         "byte_length": len(raw)}):
            raise AuthorityError("The publication artifact does not match the host-derived frozen identity.")
        self._verify_stored_artifact(artifact, raw)
        self.authority.verify(publication["receipt"], publication_target,
                              idempotency_key=publication["idempotency_key"])
        exact = tuple(sorted((freeze_receipt, *source_receipts, publication_receipt),
                             key=lambda item: item["receipt_id"]))
        if tuple(operation_receipts) != exact:
            raise AuthorityError("Genesis dependencies differ from the exact frozen source inventory.")
        envelope = {"identity": identity, "publication_event_sha256": event["event_sha256"],
                    "envelope": {"schema": "frozen-envelope-v1", "identity": identity}}
        return plan, envelope, exact

    def _identity_from_freeze(self, state, plan, target, event):
        approval = event["payload"].get("approval_content_sha256")
        if not isinstance(approval, str):
            raise AuthorityError("The retained freeze has no exact approval content digest.")
        identity = {
            "stream": target.workflow_stream,
            "freeze_event_sha256": event["event_sha256"],
            "planning_revision": plan.revision,
            "review_content_sha256": plan.review_content_sha256,
            "report_set_sha256": state.report_set_sha256,
            "approval_content_sha256": approval,
            "policy_sha256": target.policy_sha256,
            "derived_envelope_sha256": frozen_bundle_sha256(
                plan.review_content_sha256, state.report_set_sha256, approval,
                target.policy_sha256,
                metadata={"freeze_event_sha256": event["event_sha256"]},
            ),
        }
        if (identity["review_content_sha256"] != target.target_record_ref.content_sha256
                or plan.foundation.strict_graph_sha256 != target.graph_binding_sha256
                or plan.review_content_sha256 != target.target_record_ref.content_sha256):
            raise AuthorityError("The frozen plan differs from its exact retained freeze target.")
        return identity

    def _verify_stored_artifact(self, artifact, expected):
        with closing(self.authority._store._connect()) as db:
            row = db.execute("SELECT media_type,content FROM bundle_artifacts WHERE digest=?",
                             (artifact["digest"],)).fetchone()
        if (row is None or row[0] != artifact["media_type"] or bytes(row[1]) != expected
                or hashlib.sha256(bytes(row[1])).hexdigest() != artifact["digest"]):
            raise AuthorityError("The retained frozen envelope artifact is absent or changed.")

    def _target_for_genesis(self, target, payload, envelope):
        from .public_planning import _target

        target = _target(target.to_claim() if hasattr(target, "to_claim") else target)
        publication_stream = "context-frozen-envelope:" + envelope["identity"]["derived_envelope_sha256"]
        rows = self.authority._store.bounded_authority_transitions(publication_stream,
                                                                    max_rows=1, max_bytes=1024 * 1024)
        events = self.authority._store.events(publication_stream)
        if len(rows) != 1 or len(events) != 1:
            raise AuthorityError("Genesis target needs one exact published envelope.")
        publication_target = _target(rows[0]["target"])
        from .contracts import ArtifactReference
        artifact = events[0]["payload"]["artifact"]
        reference = ArtifactReference(artifact["digest"], artifact["media_type"], artifact["byte_length"])
        source = replace(publication_target, action="context_frozen_bundle_get",
                          scope=("context:frozen-get:" + reference.digest,),
                          expected_parent_revision=events[0]["revision"],
                          expected_state_head_sha256=events[0]["event_sha256"])
        payload_sha = sha256_bytes(canonical_json(payload))
        expected = replace(source, action="context_run_create",
                           workflow_stream="context-run:" + payload["run_id"],
                           scope=("context:run-create:" + payload_sha,),
                           expected_parent_revision=0, expected_state_head_sha256=None)
        stable = replace(expected, scope=("context:run-create-run:" + payload["run_id"],))
        if target != expected and target != stable:
            raise AuthorityError("Genesis target does not bind the exact frozen publication and run.")
        return target

    def _inspect_workspace(self, lease, plan):
        from .baseline import inspect_starting_tree, validate_run_start_baseline

        options = {"max_paths": lease.max_paths,
                   "max_inventory_bytes": lease.max_inventory_bytes}
        if getattr(lease, "git_reader", None) is not None:
            options["git_reader"] = lease.git_reader
        actual = inspect_starting_tree(lease.repository_root, lease.snapshot,
                                       lease.budget, lease.policy, **options)
        return validate_run_start_baseline(plan, lease.baseline, lease.snapshot, actual)

    def _protect_and_pin_state(self):
        root = self.runtime.store.root
        self._root_identity = _check_private_directory(root, self._root_identity)
        for name in ("state.sqlite3", "context-bundles.sqlite3"):
            db_path = root / name
            if db_path.exists():
                self._database_identities[name] = _check_private_file(
                    db_path, self._database_identities.get(name),
                )

    def _check_state(self):
        _check_private_directory(self.runtime.store.root, self._root_identity)
        for name, identity in self._database_identities.items():
            _check_private_file(self.runtime.store.root / name, identity)


class _GenesisAdmissionLease:
    guarantee = "through_commit"

    def __init__(self, owner, workspace_lease, plan, envelope, dependencies,
                 expected_payload, target, receipt, operation_id):
        self.owner, self.workspace_lease = owner, workspace_lease
        self.plan, self.envelope, self.dependencies = plan, envelope, dependencies
        self.expected_payload, self.target = expected_payload, target
        self.receipt, self.operation_id = receipt, operation_id
        self.active = True

    def current(self):
        if not self.active or self.workspace_lease.current() is not True:
            return False
        try:
            plan, envelope, dependencies = self.owner._resolve_frozen_publication(self.dependencies)
            return (dependencies == self.dependencies and plan.review_content_sha256 == self.plan.review_content_sha256
                    and envelope == self.envelope and self.workspace_lease.current() is True)
        except Exception:
            return False

    def precommit_check(self):
        if self.current() is not True:
            return False
        try:
            baseline = self.owner._inspect_workspace(self.workspace_lease, self.plan)
            same = (baseline["baseline_sha256"] == self.expected_payload["baseline_sha256"]
                    and baseline["starting_tree_sha256"] == self.expected_payload["starting_tree_sha256"]
                    and baseline["head_commit"] == self.expected_payload["baseline_git_sha"]
                    and baseline["object_format"] == self.expected_payload["git_object_format"]
                    and baseline["capture_gaps"] == self.expected_payload["capture_gaps"])
            return same and self.current() is True
        except Exception:
            return False

    def validate_event(self, *, receipt, target, event_type, payload, operation_receipts):
        return (event_type == "runtime_initialized" and target == self.target
                and receipt == self.receipt and payload == self.expected_payload
                and tuple(operation_receipts) == self.dependencies
                and self.current() is True)

    def validate_run_dependencies(self, operation_receipts):
        return tuple(operation_receipts) == self.dependencies and self.current() is True

    def close(self):
        self.active = False


def _prepare_state_root(value):
    raw = Path(value).expanduser()
    if not raw.is_absolute() or ".." in raw.parts or os.path.normpath(os.fspath(raw)) != os.fspath(raw):
        raise ValidationError("Host planning state needs a normalized absolute path.")
    try:
        _check_private_directory(raw.parent, require_private_leaf=False)
        try:
            raw.mkdir(mode=0o700)
        except FileExistsError:
            pass
        _check_private_directory(raw)
    except OSError as exc:
        raise AuthorityError("Host planning state is unavailable.") from exc
    return raw


def _check_private_directory(path, expected=None, *, require_private_leaf=True):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptors = []
    try:
        library = _libc()
        descriptors.append(os.open("/", flags))
        identities = []
        current = Path("/")
        for part in Path(path).parts[1:]:
            fd = os.open(part, flags, dir_fd=descriptors[-1])
            descriptors.append(fd)
            current = current / part
            info = os.fstat(fd)
            _require_no_acl(library, fd)
            mode = stat.S_IMODE(info.st_mode)
            is_leaf = current == Path(path)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                    or is_leaf and require_private_leaf
                    and (info.st_uid != os.geteuid() or mode != 0o700)):
                raise AuthorityError("Host planning state path or ancestor is writable outside the host.")
            identities.append((info.st_dev, info.st_ino, info.st_uid, mode))
        identity = tuple(identities)
        if expected is not None and identity != expected:
            raise AuthorityError("Host planning state directory ownership or identity changed.")
        return identity
    except OSError as exc:
        raise AuthorityError("Host planning state directory is not protected.") from exc
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def _check_private_file(path, expected=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
        info = os.fstat(fd)
        _require_no_acl(_libc(), fd)
        identity = (info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode))
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or expected is not None and identity != expected):
            raise AuthorityError("Host planning database ownership or identity changed.")
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(path) + suffix)
            try:
                side = sidecar.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(side.st_mode) or not stat.S_ISREG(side.st_mode):
                raise AuthorityError("Host planning database sidecars must be regular files.")
            side_fd = os.open(sidecar, flags)
            try:
                side_info = os.fstat(side_fd)
                _require_no_acl(_libc(), side_fd)
                if (side_info.st_uid != os.geteuid() or side_info.st_nlink != 1
                        or stat.S_IMODE(side_info.st_mode) & 0o077):
                    raise AuthorityError("Host planning database sidecar permissions are invalid.")
            finally:
                os.close(side_fd)
        return identity
    except OSError as exc:
        raise AuthorityError("Host planning database is not protected.") from exc
    finally:
        if "fd" in locals():
            os.close(fd)
