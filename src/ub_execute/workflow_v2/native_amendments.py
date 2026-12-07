"""Validate narrow native proof contract amendments."""
from copy import deepcopy
from pathlib import Path, PurePosixPath

from .contracts import WorkflowError


_CONTRACT_FIELDS = frozenset({"case_id", "native_runner"})


def validate_contract_amendment(original_profile, amended_profile, *, config_path=None):
    """Allow exact selector, Vitest setup, and input binding changes only."""
    if not isinstance(original_profile, dict) or not isinstance(amended_profile, dict):
        raise WorkflowError("Native amendment profiles must be objects")
    before = deepcopy(original_profile)
    after = deepcopy(amended_profile)
    before.pop("profile_revision", None)
    after.pop("profile_revision", None)
    before_contracts = before.get("proof_contracts")
    after_contracts = after.get("proof_contracts")
    before["proof_contracts"] = []
    after["proof_contracts"] = []
    if before != after or not isinstance(before_contracts, list) or not isinstance(after_contracts, list):
        raise WorkflowError("Native amendment cannot change profile policy or scope")
    if len(before_contracts) != len(after_contracts):
        raise WorkflowError("Native amendment cannot add or remove proof contracts")
    if any(not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]
           for item in before_contracts + after_contracts):
        raise WorkflowError("Native amendment contract identities are invalid")
    after_by_id = {item.get("id"): item for item in after_contracts if isinstance(item, dict)}
    if len(after_by_id) != len(after_contracts) or len({item["id"] for item in before_contracts}) != len(before_contracts):
        raise WorkflowError("Native amendment contract identities are invalid")
    owned_targets = {path for item in before_contracts if "native_runner" in item
                     for path in item.get("target_paths", [])}
    for old in before_contracts:
        if not isinstance(old, dict) or old.get("id") not in after_by_id:
            raise WorkflowError("Native amendment cannot change proof contract identities")
        new = after_by_id[old["id"]]
        if not isinstance(new.get("case_id"), str) or not new["case_id"].strip():
            raise WorkflowError("Native amendment selector must be non-empty text")
        if "native_runner" not in old:
            if old != new:
                raise WorkflowError("Native amendment cannot change non-native proof contracts")
            continue
        old_fixed = {key: value for key, value in old.items() if key not in _CONTRACT_FIELDS}
        new_fixed = {key: value for key, value in new.items() if key not in _CONTRACT_FIELDS}
        if old_fixed != new_fixed:
            raise WorkflowError("Native amendment cannot change assertions, fixtures, or challenges")
        old_runner, new_runner = old.get("native_runner"), new.get("native_runner")
        if not isinstance(old_runner, dict) or not isinstance(new_runner, dict):
            raise WorkflowError("Native amendment supports native proof contracts only")
        if (set(old_runner) != set(new_runner) or
                {key: value for key, value in old_runner.items() if key not in {"argv", "inputs"}} !=
                {key: value for key, value in new_runner.items() if key not in {"argv", "inputs"}}):
            raise WorkflowError("Native amendment cannot change runner identity or environment")
        if not isinstance(new_runner.get("argv"), list) or not isinstance(new_runner.get("inputs"), list):
            raise WorkflowError("Native amendment runner bindings are invalid")
        if any(not isinstance(value, str) or not value for value in new_runner["argv"] + new_runner["inputs"]):
            raise WorkflowError("Native amendment runner bindings must contain text")
        old_argv, new_argv = old_runner.get("argv"), new_runner["argv"]
        if not isinstance(old_argv, list):
            raise WorkflowError("Native amendment runner bindings are invalid")
        if new_argv != old_argv:
            if (not isinstance(config_path, str) or not config_path or
                    new_argv != [*old_argv, "--config", config_path]):
                raise WorkflowError("Native amendment can only add its reviewed tracked Vitest config")
        if len(new_runner["inputs"]) != len(set(new_runner["inputs"])):
            raise WorkflowError("Native amendment input bindings must be unique")
        if any(path.startswith("/") or ".." in PurePosixPath(path).parts for path in new_runner["inputs"]):
            raise WorkflowError("Native amendment inputs must use repository-relative paths")
        if not set(old_runner["inputs"]) <= set(new_runner["inputs"]):
            raise WorkflowError("Native amendment cannot remove existing proof inputs")
        added_inputs = set(new_runner["inputs"]) - set(old_runner["inputs"])
        if not added_inputs <= owned_targets:
            raise WorkflowError("Native amendment inputs can add only already-owned native target paths")


def profile_contract_hash(profile):
    from .contracts import digest_json
    return digest_json(profile["proof_contracts"])


def profile_amendment_hash(profile):
    from .contracts import digest_json
    return digest_json(profile)


def _affected_manifest(records):
    relevant = {"proof_evidence", "standards_evidence", "check", "luna_review", "terra_review",
                "walkthrough", "progress_outcome", "progress_recovery"}
    return [{"sequence": row["sequence"], "type": row["event"].get("type"),
             "payload_sha256": row["payload_hash"]}
            for row in records if row["event"].get("type") in relevant]


def _review_artifact(root, reference):
    from .defaults import _reference
    value = _reference(root, reference, "Native amendment review")
    required = {"schema", "version", "reviewer_id", "base_workflow_hash", "expected_head",
                "owner_agent_id", "old_profile_sha256", "new_profile_sha256", "changes_sha256",
                "support_inputs", "config_path", "source_commit", "test_sources", "approved", "finding_ids"}
    if (set(value) != required or value.get("schema") != "workflow-v2-native-amendment-review" or
            type(value.get("version")) is not int or value["version"] != 1 or
            type(value.get("approved")) is not bool or not value["approved"] or
            not isinstance(value.get("reviewer_id"), str) or not value["reviewer_id"].strip() or
            not isinstance(value.get("finding_ids"), list) or value["finding_ids"]):
        raise WorkflowError("Native amendment review is invalid or did not approve the changes")
    return value


def _validate_amendment_artifact(base, root, event, records):
    from .defaults import _reference
    artifact = _reference(root, event["artifact_ref"], "Native amendment")
    required = {"schema", "version", "base_workflow_hash", "expected_head", "owner_agent_id",
                "reason", "approval", "original_profile_sha256", "amended_profile",
                "amended_profile_sha256", "original_contracts_sha256", "amended_contracts_sha256",
                "changes_sha256", "review_ref", "support_inputs", "config_path", "source_commit", "test_sources", "affected_evidence"}
    if (set(artifact) != required or artifact.get("schema") != "workflow-v2-native-contract-amendment" or
            type(artifact.get("version")) is not int or artifact["version"] != 1 or
            artifact.get("base_workflow_hash") != base["workflow_hash"] or
            artifact.get("expected_head") != event.get("expected_head") or
            artifact.get("owner_agent_id") != event.get("owner_agent_id")):
        raise WorkflowError("Native amendment artifact binding is invalid")
    if artifact.get("affected_evidence") != _affected_manifest(records):
        raise WorkflowError("Native amendment must preserve the complete prior evidence inventory")
    original = _profile_before_amendment(base, root, records)
    amended = artifact.get("amended_profile")
    if not isinstance(original, dict) or not isinstance(amended, dict):
        raise WorkflowError("Native amendment needs an original and amended safeguards profile")
    if artifact["original_profile_sha256"] != profile_amendment_hash(original) or artifact["amended_profile_sha256"] != profile_amendment_hash(amended):
        raise WorkflowError("Native amendment profile digest is stale")
    if (artifact["original_contracts_sha256"] != profile_contract_hash(original) or
            artifact["amended_contracts_sha256"] != profile_contract_hash(amended)):
        raise WorkflowError("Native amendment contract digest is stale")
    from .contracts import digest_json
    event_bindings = {"old_profile_sha256": artifact["original_profile_sha256"],
                      "new_profile_sha256": artifact["amended_profile_sha256"],
                      "old_contracts_sha256": artifact["original_contracts_sha256"],
                      "new_contracts_sha256": artifact["amended_contracts_sha256"],
                      "affected_evidence_sha256": digest_json(artifact["affected_evidence"])}
    if any(event.get(key) != value for key, value in event_bindings.items()):
        raise WorkflowError("Native amendment event hashes do not match its artifact")
    config_paths = {arg for contract in amended["proof_contracts"] if isinstance(contract, dict)
                    for arg in contract.get("native_runner", {}).get("argv", [])
                    if isinstance(arg, str) and arg.endswith((".mts", ".mjs", ".ts", ".js"))}
    # The request selects one tracked setup file. Review and support bindings
    # below bind its exact bytes to the current Git commit.
    config_path = artifact.get("config_path")
    if not isinstance(config_path, str) or config_path not in config_paths:
        raise WorkflowError("Native amendment config path is not present in its runner bindings")
    validate_contract_amendment(original, amended, config_path=config_path)
    if not isinstance(artifact.get("reason"), str) or not artifact["reason"].strip() or len(artifact["reason"]) > 2000:
        raise WorkflowError("Native amendment reason is invalid")
    approval = artifact.get("approval")
    if (not isinstance(approval, dict) or set(approval) != {"approved", "approver_id", "statement"} or
            approval.get("approved") is not True or not isinstance(approval.get("approver_id"), str) or
            not approval["approver_id"].strip() or not isinstance(approval.get("statement"), str) or
            not approval["statement"].strip()):
        raise WorkflowError("Native amendment needs explicit approval")
    owner = next((row["event"].get("owner_agent_id") for row in reversed(records)
                  if row["event"].get("type") == "candidate"), None)
    if owner is None:
        owner = next((row["event"].get("owner_agent_id") for row in records
                      if row["event"].get("type") in {"adopt_defaults", "amend_native_contracts"}), None)
    if owner != event["owner_agent_id"]:
        raise WorkflowError("Native amendment must retain the current implementation owner")
    support = artifact.get("support_inputs")
    if not isinstance(support, list) or not support:
        raise WorkflowError("Native amendment needs reviewed support files")
    from .native_support import validate_support_files
    paths = [item.get("path") for item in support if isinstance(item, dict) and set(item) == {"path", "sha256"}]
    if not paths or len(paths) != len(support) or len(set(paths)) != len(support):
        raise WorkflowError("Native amendment support file list is invalid")
    from .compile import compile_workflow
    effective_input = deepcopy(base["input"])
    effective_input["safeguards_profile"] = amended
    effective = compile_workflow(effective_input, root)
    test_sources = artifact.get("test_sources")
    expected_test_paths = sorted({test["path"] for contract in amended["proof_contracts"]
                                  if "native_runner" in contract
                                  for test in base["input"]["tests"] if test["id"] == contract["test_id"]})
    if not isinstance(test_sources, dict) or sorted(test_sources) != expected_test_paths:
        raise WorkflowError("Native amendment test source snapshot is incomplete")
    from .contracts import sha256
    for path, expected in test_sources.items():
        source = root / path
        if source.is_symlink() or not source.is_file() or sha256(source.read_bytes()) != expected:
            raise WorkflowError("Native amendment test source changed after independent review")
    verified = validate_support_files(effective, root, paths)
    if any(verified["files"].get(item["path"]) != item["sha256"] for item in support):
        raise WorkflowError("Native amendment support file digest is stale")
    if config_path not in paths:
        raise WorkflowError("Native amendment config must be one of its Git-bound support files")
    from .native_support import verify_support_binding
    if not verify_support_binding(effective, root, artifact.get("source_commit"),
                                  {item["path"]: item["sha256"] for item in support}):
        raise WorkflowError("Native amendment support commit is stale or changed")
    changes = {"old": original, "new": amended, "support_inputs": support,
               "config_path": config_path, "source_commit": artifact["source_commit"],
               "test_sources": test_sources}
    if artifact["changes_sha256"] != __import__("ub_execute.workflow_v2.contracts", fromlist=["digest_json"]).digest_json(changes):
        raise WorkflowError("Native amendment change digest is invalid")
    review = _review_artifact(root, artifact["review_ref"])
    expected_review = {"base_workflow_hash": base["workflow_hash"], "expected_head": event["expected_head"],
                       "owner_agent_id": event["owner_agent_id"],
                       "old_profile_sha256": artifact["original_profile_sha256"],
                       "new_profile_sha256": artifact["amended_profile_sha256"],
                       "changes_sha256": artifact["changes_sha256"], "support_inputs": support,
                       "config_path": config_path, "source_commit": artifact["source_commit"],
                       "test_sources": test_sources}
    if any(review.get(key) != value for key, value in expected_review.items()) or review["reviewer_id"] in {owner, approval["approver_id"]}:
        raise WorkflowError("Native amendment review is stale or not independent")
    return artifact


def prepare_native_amendment(workflow_input, repository_root, state_path, request):
    """Create an immutable, independently reviewed amendment proposal."""
    from copy import deepcopy
    from pathlib import Path
    from .compile import compile_workflow
    from .contracts import canonical_bytes, digest_json, sha256
    from .defaults import _publish_private_artifact, _safe_state_path
    from .state import _head, _read
    base = compile_workflow(workflow_input, repository_root)
    root = Path(base["repository_root"]).resolve()
    state = _safe_state_path(root, state_path)
    if not isinstance(request, dict) or set(request) != {
            "reason", "approval", "amended_profile", "review_ref", "support_inputs", "config_path"}:
        raise WorkflowError("Native amendment request fields are invalid")
    records = _read(state, base["workflow_hash"])
    if any(row["event"].get("type") == "amend_native_contracts" for row in records):
        raise WorkflowError("Native contracts were already amended for this workflow")
    owner = next((row["event"].get("owner_agent_id") for row in reversed(records)
                  if row["event"].get("type") == "candidate"), None)
    if owner is None:
        raise WorkflowError("Native amendment needs a recorded implementation owner")
    from .defaults import effective_state_workflow
    active = effective_state_workflow(base, records, root)
    old_profile = active["input"].get("safeguards_profile")
    amended = request["amended_profile"]
    config_path = request["config_path"]
    validate_contract_amendment(old_profile, amended, config_path=config_path)
    effective_input = deepcopy(base["input"])
    effective_input["safeguards_profile"] = amended
    compile_workflow(effective_input, root)
    from .native_support import validate_support_files
    support = request["support_inputs"]
    if not isinstance(support, list) or not support or len(support) > 128 or any(not isinstance(item, dict) or set(item) != {"path", "sha256"} for item in support):
        raise WorkflowError("Native amendment requires bounded path and SHA-256 support bindings")
    support_input = deepcopy(base["input"])
    support_input["safeguards_profile"] = amended
    effective = compile_workflow(support_input, root)
    support_result = validate_support_files(effective, root, [item["path"] for item in support])
    if any(support_result["files"].get(item["path"]) != item["sha256"] for item in support):
        raise WorkflowError("Native amendment support digest is stale")
    if config_path not in support_result["files"]:
        raise WorkflowError("Native amendment config must be a reviewed support file")
    old_sha, new_sha = profile_amendment_hash(old_profile), profile_amendment_hash(amended)
    from .contracts import sha256
    test_paths = sorted({test["path"] for contract in amended["proof_contracts"]
                         if "native_runner" in contract
                         for test in base["input"]["tests"] if test["id"] == contract["test_id"]})
    test_sources = {path: sha256((root / path).read_bytes()) for path in test_paths}
    changes = {"old": old_profile, "new": amended, "support_inputs": support,
               "config_path": config_path, "source_commit": support_result["source_commit"],
               "test_sources": test_sources}
    changes_sha = digest_json(changes)
    review = _review_artifact(root, request["review_ref"])
    approval = request["approval"]
    if not isinstance(approval, dict) or set(approval) != {"approved", "approver_id", "statement"}:
        raise WorkflowError("Native amendment approval fields are invalid")
    expected_review = {"base_workflow_hash": base["workflow_hash"], "expected_head": _head(records),
                       "owner_agent_id": owner, "old_profile_sha256": old_sha,
                       "new_profile_sha256": new_sha, "changes_sha256": changes_sha,
                       "support_inputs": support, "config_path": config_path,
                       "source_commit": support_result["source_commit"], "test_sources": test_sources}
    if (any(review.get(key) != value for key, value in expected_review.items()) or
            review["reviewer_id"] in {owner, approval.get("approver_id")}):
        raise WorkflowError("Independent native amendment review does not bind this proposal")
    artifact = {"schema": "workflow-v2-native-contract-amendment", "version": 1,
                "base_workflow_hash": base["workflow_hash"], "expected_head": _head(records),
                "owner_agent_id": owner, "reason": request["reason"], "approval": approval,
                "original_profile_sha256": old_sha, "amended_profile": amended,
                "amended_profile_sha256": new_sha, "original_contracts_sha256": profile_contract_hash(old_profile),
                "amended_contracts_sha256": profile_contract_hash(amended), "changes_sha256": changes_sha,
                "review_ref": request["review_ref"], "support_inputs": support,
                "config_path": config_path,
                "source_commit": support_result["source_commit"],
                "test_sources": test_sources,
                "affected_evidence": _affected_manifest(records)}
    if (not isinstance(artifact["reason"], str) or not artifact["reason"].strip() or len(artifact["reason"]) > 2000 or
            not isinstance(approval, dict) or set(approval) != {"approved", "approver_id", "statement"} or
            approval.get("approved") is not True or not isinstance(approval.get("approver_id"), str) or not approval["approver_id"].strip() or
            not isinstance(approval.get("statement"), str) or not approval["statement"].strip()):
        raise WorkflowError("Native amendment reason or explicit approval is invalid")
    raw = canonical_bytes(artifact)
    digest = sha256(raw)
    _publish_private_artifact(root, raw, digest)
    return {"schema": "workflow-v2-native-contract-amendment-proposal", "version": 1,
            "artifact_ref": {"path": f".state/workflow-v2-defaults/{digest}.json", "sha256": digest}, "base_workflow_hash": base["workflow_hash"],
            "expected_head": _head(records), "owner_agent_id": owner,
            "old_profile_sha256": old_sha, "new_profile_sha256": new_sha,
            "changes_sha256": changes_sha}


def adopt_native_amendment(workflow_input, repository_root, state_path, proposal_ref,
                           expected_head, idempotency_key, owner_agent_id):
    """Append a reviewed amendment with journal compare-and-swap protection."""
    from pathlib import Path
    from .compile import compile_workflow
    from .defaults import _safe_state_path
    from .state import _head, _read, record_transition
    base = compile_workflow(workflow_input, repository_root)
    root = Path(base["repository_root"]).resolve()
    state = _safe_state_path(root, state_path)
    records = _read(state, base["workflow_hash"])
    replay = next((row for row in records if row["idempotency_key"] == idempotency_key), None)
    if replay is not None:
        prior = replay["event"]
        if (prior.get("type") != "amend_native_contracts" or prior.get("artifact_ref") != proposal_ref or
                prior.get("owner_agent_id") != owner_agent_id or prior.get("expected_head") != expected_head or
                prior.get("base_workflow_hash") != base["workflow_hash"]):
            raise WorkflowError("Idempotency key was reused with a changed amendment")
        from .defaults import effective_state_workflow
        effective = effective_state_workflow(base, records, root)
        return {"event": replay["event"], "artifact_ref": proposal_ref,
                "sequence": replay["sequence"], "head": replay["record_hash"],
                "effective_compiled_workflow": effective}
    if _head(records) != expected_head:
        raise WorkflowError("Native amendment journal head is stale")
    from .defaults import _reference
    artifact = _reference(root, proposal_ref, "Native amendment")
    expected_fields = {"schema", "version", "base_workflow_hash", "expected_head", "owner_agent_id",
                       "reason", "approval", "original_profile_sha256", "amended_profile",
                       "amended_profile_sha256", "original_contracts_sha256", "amended_contracts_sha256",
                       "changes_sha256", "review_ref", "support_inputs", "config_path", "source_commit",
                       "test_sources", "affected_evidence"}
    if (set(artifact) != expected_fields or artifact.get("schema") != "workflow-v2-native-contract-amendment" or
            type(artifact.get("version")) is not int or artifact["version"] != 1 or
            not all(isinstance(artifact.get(key), str) for key in
                    ("original_profile_sha256", "amended_profile_sha256", "original_contracts_sha256",
                     "amended_contracts_sha256"))):
        raise WorkflowError("Native amendment proposal artifact fields are invalid")
    event = {"type": "amend_native_contracts", "version": 1,
             "base_workflow_hash": base["workflow_hash"], "artifact_ref": proposal_ref,
             "owner_agent_id": owner_agent_id, "expected_head": expected_head,
             "old_profile_sha256": artifact["original_profile_sha256"],
             "new_profile_sha256": artifact["amended_profile_sha256"],
             "old_contracts_sha256": artifact["original_contracts_sha256"],
             "new_contracts_sha256": artifact["amended_contracts_sha256"]}
    from .contracts import digest_json
    event["affected_evidence_sha256"] = digest_json(artifact["affected_evidence"])
    artifact = _validate_amendment_artifact(base, root, event, records)
    if artifact["expected_head"] != expected_head or artifact["owner_agent_id"] != owner_agent_id:
        raise WorkflowError("Native amendment proposal is stale or belongs to another owner")
    result = record_transition(base, state, expected_head, idempotency_key, event)
    from .defaults import effective_state_workflow
    effective = effective_state_workflow(base, _read(state, base["workflow_hash"]), root)
    return {"event": event, "artifact_ref": proposal_ref, **result,
            "effective_compiled_workflow": effective}


def _profile_before_amendment(base, root, records):
    """Resolve adoption and context refreshes before the current amendment."""
    from .defaults import _apply_context_refresh, _overlay_from_event
    adoption = next((row for row in records if row["event"].get("type") == "adopt_defaults"), None)
    if adoption is None:
        return base["input"].get("safeguards_profile")
    overlay = _overlay_from_event(base, adoption["event"], root)
    for row in records[adoption["sequence"]:]:
        if row["event"].get("type") == "refresh_context":
            overlay = _apply_context_refresh(base, row["event"], root, overlay, records)
        elif row["event"].get("type") == "amend_native_contracts":
            break
    return overlay["safeguards_profile"]


def validate_effective_amendment_metadata(workflow, root):
    """Verify the support and test bindings carried by an effective workflow."""
    metadata = workflow.get("native_amendment") if isinstance(workflow, dict) else None
    if metadata is None:
        return None
    required = {"artifact_ref", "base_workflow_hash", "support_inputs", "config_path",
                "source_commit", "test_sources", "review_ref", "changes_sha256"}
    if not isinstance(metadata, dict) or set(metadata) != required:
        raise WorkflowError("Effective native amendment metadata is invalid")
    from .defaults import _reference
    artifact = _reference(root, metadata["artifact_ref"], "Native amendment")
    expected = {key: artifact[key] for key in ("base_workflow_hash", "support_inputs", "config_path",
                                                "source_commit", "test_sources", "review_ref", "changes_sha256")}
    if (metadata != {"artifact_ref": metadata["artifact_ref"], **expected} or
            profile_amendment_hash(workflow["input"].get("safeguards_profile", {})) != artifact["amended_profile_sha256"]):
        raise WorkflowError("Effective native amendment metadata does not match its reviewed artifact")
    review = _review_artifact(root, artifact["review_ref"])
    review_expected = {"base_workflow_hash": artifact["base_workflow_hash"],
                       "expected_head": artifact["expected_head"], "owner_agent_id": artifact["owner_agent_id"],
                       "old_profile_sha256": artifact["original_profile_sha256"],
                       "new_profile_sha256": artifact["amended_profile_sha256"],
                       "changes_sha256": artifact["changes_sha256"], "support_inputs": artifact["support_inputs"],
                       "config_path": artifact["config_path"], "source_commit": artifact["source_commit"],
                       "test_sources": artifact["test_sources"]}
    if (any(review.get(key) != value for key, value in review_expected.items()) or
            review["reviewer_id"] in {artifact["owner_agent_id"], artifact["approval"]["approver_id"]}):
        raise WorkflowError("Effective native amendment review does not match its artifact")
    from .native_support import verify_support_binding
    support_map = {item["path"]: item["sha256"] for item in artifact["support_inputs"]}
    if not verify_support_binding(workflow, root, artifact["source_commit"], support_map):
        raise WorkflowError("Reviewed native amendment support files changed")
    from .contracts import sha256
    for path, digest in artifact["test_sources"].items():
        source = Path(root) / path
        if source.is_symlink() or not source.is_file() or sha256(source.read_bytes()) != digest:
            raise WorkflowError("Reviewed native amendment test source changed")
    return artifact


def verify_amended_support_binding(workflow, root, artifact, source_commit, support_map):
    """Require phase evidence to use reviewed files from a descendant commit."""
    expected = {item["path"]: item["sha256"] for item in artifact["support_inputs"]}
    if (support_map != expected or not isinstance(source_commit, str) or
            not __import__('re').fullmatch(r'[0-9a-f]{40,64}', source_commit)):
        return False
    from .native_support import _git, source_commit as current_source_commit, verify_support_binding
    try:
        source_root, _current = current_source_commit(workflow, root)
        _git(source_root, "merge-base", "--is-ancestor", artifact["source_commit"], source_commit)
    except (WorkflowError, OSError):
        return False
    return verify_support_binding(workflow, root, source_commit, support_map)
