"""Initialize a context-profile history behind a trusted host fence."""

import re
from dataclasses import replace

from .authority import SourceApprovalDependency, authority_operation_sha256
from .baseline import inspect_starting_tree, validate_run_start_baseline
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes
from .public_frozen import read_published_envelope
from .public_planning import _closed, _target


def _run_authority_receipts(verifier, envelope):
    identity = envelope["identity"]
    rows = verifier._store.bounded_authority_transitions(identity["stream"], max_rows=1024,
                                                          max_bytes=64 * 1024 * 1024)
    matches = [item for item in rows if item["event_sha256"] == identity["freeze_event_sha256"]]
    if len(matches) != 1 or not isinstance(matches[0].get("operation_intent"), dict):
        raise AuthorityError("Run creation needs the retained freeze evidence.")
    freeze = matches[0]
    inventory = freeze["operation_intent"].get("source_dependencies")
    provider = verifier._host_verifier
    if not callable(getattr(provider, "planning_freeze_dependencies", None)) or not isinstance(inventory, list):
        raise AuthorityError("Run creation needs the host freeze dependencies.")
    host = provider.planning_freeze_dependencies(freeze["idempotency_key"], freeze["receipt_id"])
    if (host.get("dependencies") != inventory
            or host.get("dependency_set_sha256") != freeze["operation_intent"].get("dependency_set_sha256")):
        raise AuthorityError("Run source dependencies differ from the host freeze.")
    receipts = [freeze["receipt"]]
    for item in inventory:
        source = SourceApprovalDependency.from_mapping(item)
        candidates = verifier._store.bounded_authority_transitions(source.event_stream, max_rows=1024,
                                                                   max_bytes=64 * 1024 * 1024)
        matches = [row for row in candidates if row["event_sha256"] == source.event_sha256
                   and row["receipt_id"] == source.receipt_id and row["event_revision"] == source.event_revision]
        if len(matches) != 1:
            raise AuthorityError("Run creation needs every retained source approval.")
        receipts.append(matches[0]["receipt"])
    stream = "context-frozen-envelope:" + identity["derived_envelope_sha256"]
    published = verifier._store.bounded_authority_transitions(stream, max_rows=1, max_bytes=1024 * 1024)
    if len(published) != 1 or published[0]["event_sha256"] != envelope["publication_event_sha256"]:
        raise AuthorityError("Run creation needs the exact publication receipt.")
    publication = published[0]
    recover = getattr(provider, "recover_operation_lease", None)
    if not callable(recover):
        raise AuthorityError("Run creation needs host publication recovery.")
    recovered = recover(publication["idempotency_key"])
    lease = recovered.get("lease") if isinstance(recovered, dict) else None
    if (not isinstance(recovered, dict) or recovered.get("status") != "committed" or recovered.get("event_sha256") != publication["event_sha256"]
            or not isinstance(lease, dict) or lease.get("receipt_id") != publication["receipt_id"]):
        raise AuthorityError("The host publication does not match the retained event.")
    receipts.append(publication["receipt"])
    return tuple(sorted(receipts, key=lambda item: item["receipt_id"]))


def create_run(runtime, request):
    """Record run genesis only while the host holds all start dependencies.

    The host lease must fence the workspace and every baseline, freeze, source,
    and publication authority through commit. It must prevent independent
    writes and revocations, not merely report that they were absent earlier.
    """
    request = json_value(request)
    _closed(request, {"run_id", "project_id", "envelope_read", "target", "operation_id", "receipt"})
    for field in ("run_id", "project_id"):
        if not isinstance(request[field], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request[field]):
            raise ValidationError("Run and project IDs must use bounded identifier characters.")
    host = getattr(runtime, "context_run_host", None)
    if not callable(getattr(host, "admit_run_start", None)):
        raise AuthorityError("Run creation needs a trusted host start lease.")
    envelope = read_published_envelope(runtime, request["envelope_read"])
    identity = envelope["identity"]
    plan = runtime._context_planning_snapshot(identity["stream"])
    if plan.review_content_sha256 != identity["review_content_sha256"]:
        raise AuthorityError("Run creation needs the exact reviewed plan.")
    verifier = runtime._context_planning_store()
    receipts = _run_authority_receipts(verifier, envelope)
    event_ipc = getattr(runtime, "context_host_event_ipc", None)
    if event_ipc is not None:
        return _create_remote_run(runtime, request, host, event_ipc, plan, envelope, receipts)
    with host.admit_run_start(request["run_id"], request["project_id"], envelope) as lease:
        if (getattr(lease, "guarantee", None) != "through_commit"
                or not callable(getattr(lease, "current", None)) or lease.current() is not True):
            raise AuthorityError("The host did not hold the complete run start lease.")

        def inspect():
            options = {"max_paths": lease.max_paths, "max_inventory_bytes": lease.max_inventory_bytes}
            git_reader = getattr(lease, "git_reader", None)
            if git_reader is not None:
                options["git_reader"] = git_reader
            actual = inspect_starting_tree(lease.repository_root, lease.snapshot, lease.budget, lease.policy,
                                           **options)
            return validate_run_start_baseline(plan, lease.baseline, lease.snapshot, actual)

        baseline = inspect()
        payload = {"schema": "context-run-initialized-v1", "project_id": request["project_id"],
                   "run_id": request["run_id"], "baseline_sha256": baseline["baseline_sha256"],
                   "starting_tree_sha256": baseline["starting_tree_sha256"],
                   "baseline_git_sha": baseline["head_commit"], "git_object_format": baseline["object_format"],
                   "capture_gaps": baseline["capture_gaps"],
                   "approved_bundle_sha256": identity["review_content_sha256"],
                   "frozen_bundle_sha256": identity["derived_envelope_sha256"],
                   "freeze_event_sha256": identity["freeze_event_sha256"],
                   "publication_event_sha256": envelope["publication_event_sha256"]}
        payload_sha = sha256_bytes(canonical_json(payload))
        stream = "context-run:" + request["run_id"]
        source_target = _target(request["envelope_read"]["target"])
        expected = replace(source_target, action="context_run_create", workflow_stream=stream,
                           scope=("context:run-create:" + payload_sha,),
                           expected_parent_revision=0, expected_state_head_sha256=None)
        target = _target(request["target"])
        stable_scope = replace(expected, scope=("context:run-create-run:" + request["run_id"],))
        if target != expected and target != stable_scope:
            raise AuthorityError("Run target does not bind the exact start state.")
        receipt = request["receipt"]
        if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
                != authority_operation_sha256(target, "runtime_initialized", payload)):
            raise AuthorityError("Run receipt does not bind the exact start state.")

        def check_current():
            if lease.current() is not True or inspect() != baseline:
                raise AuthorityError("The run start lease or repository changed.")
            if read_published_envelope(runtime, request["envelope_read"]) != envelope:
                raise AuthorityError("The approved bundle changed during run creation.")
            return lease.current() is True

        event_ipc = getattr(runtime, "context_host_event_ipc", None)
        committer = event_ipc if event_ipc is not None else verifier
        result = committer.commit_transition(
            receipt, target, idempotency_key=request["operation_id"],
            event_type="runtime_initialized", payload=payload, precommit_check=check_current,
            operation_receipts=receipts,
        )
        if result.replayed or event_ipc is not None:
            check_current()
        return {"run_id": request["run_id"], "stream": stream, "event_sha256": result.event.event_sha256,
                "replayed": result.replayed, "dispatch_ready": False,
                "blockers": ["task_lifecycle_not_admitted"], "identity": payload}


def _create_remote_run(runtime, request, host, event_ipc, plan, envelope, receipts):
    """Inspect before and after a commit fenced independently by the event host."""
    identity = envelope["identity"]

    def inspect(lease):
        if (getattr(lease, "guarantee", None) != "through_commit"
                or not callable(getattr(lease, "current", None)) or lease.current() is not True):
            raise AuthorityError("The host did not hold the complete run start lease.")
        options = {"max_paths": lease.max_paths, "max_inventory_bytes": lease.max_inventory_bytes}
        if getattr(lease, "git_reader", None) is not None:
            options["git_reader"] = lease.git_reader
        actual = inspect_starting_tree(lease.repository_root, lease.snapshot, lease.budget, lease.policy, **options)
        baseline = validate_run_start_baseline(plan, lease.baseline, lease.snapshot, actual)
        if lease.current() is not True:
            raise AuthorityError("The run start lease or repository changed.")
        return baseline

    def check_envelope():
        if read_published_envelope(runtime, request["envelope_read"]) != envelope:
            raise AuthorityError("The approved bundle changed during run creation.")

    with host.admit_run_start(request["run_id"], request["project_id"], envelope) as lease:
        baseline = inspect(lease)
        if inspect(lease) != baseline:
            raise AuthorityError("The run start lease or repository changed.")
        check_envelope()
        if lease.current() is not True:
            raise AuthorityError("The run start lease or repository changed.")

    payload = {"schema": "context-run-initialized-v1", "project_id": request["project_id"],
               "run_id": request["run_id"], "baseline_sha256": baseline["baseline_sha256"],
               "starting_tree_sha256": baseline["starting_tree_sha256"],
               "baseline_git_sha": baseline["head_commit"], "git_object_format": baseline["object_format"],
               "capture_gaps": baseline["capture_gaps"],
               "approved_bundle_sha256": identity["review_content_sha256"],
               "frozen_bundle_sha256": identity["derived_envelope_sha256"],
               "freeze_event_sha256": identity["freeze_event_sha256"],
               "publication_event_sha256": envelope["publication_event_sha256"]}
    stream = "context-run:" + request["run_id"]
    source_target = _target(request["envelope_read"]["target"])
    expected = replace(source_target, action="context_run_create", workflow_stream=stream,
                       scope=("context:run-create:" + sha256_bytes(canonical_json(payload)),),
                       expected_parent_revision=0, expected_state_head_sha256=None)
    target = _target(request["target"])
    if target not in (expected, replace(expected, scope=("context:run-create-run:" + request["run_id"],))):
        raise AuthorityError("Run target does not bind the exact start state.")
    receipt = request["receipt"]
    if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
            != authority_operation_sha256(target, "runtime_initialized", payload)):
        raise AuthorityError("Run receipt does not bind the exact start state.")

    # The event host reacquires the workspace, derives the same payload, and
    # holds its own lease and authority dependencies throughout the commit.
    result = event_ipc.commit_transition(
        receipt, target, idempotency_key=request["operation_id"],
        event_type="runtime_initialized", payload=payload, operation_receipts=receipts)

    with host.admit_run_start(request["run_id"], request["project_id"], envelope) as lease:
        if inspect(lease) != baseline:
            raise AuthorityError("The run start lease or repository changed.")
        check_envelope()
        if lease.current() is not True:
            raise AuthorityError("The run start lease or repository changed.")
    return {"run_id": request["run_id"], "stream": stream, "event_sha256": result.event.event_sha256,
            "replayed": result.replayed, "dispatch_ready": False,
            "blockers": ["task_lifecycle_not_admitted"], "identity": payload}
