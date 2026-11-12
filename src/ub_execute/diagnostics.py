"""Read-only planning advice and task readiness diagnostics."""

import json
import shlex
from pathlib import Path

from .parent import ParentManager
from .provenance import runner_fingerprint
from .workspace import changed_paths, fingerprints, git, require_clean, selected
from .scope import allows as scope_allows, current_revision
from . import qualification


def _finding(code, message, task_ids=None):
    item = {"code": code, "message": message}
    if task_ids:
        item["task_ids"] = sorted(set(task_ids))
    return item


def _overlap(left, right):
    # Treat shared literal prefixes as possible ownership overlap.
    left = left.rstrip("/")
    right = right.rstrip("/")
    if left == right:
        return True
    if any(char in left + right for char in "*?["):
        literal_left = left.split("*", 1)[0].split("?", 1)[0].split("[", 1)[0]
        literal_right = right.split("*", 1)[0].split("?", 1)[0].split("[", 1)[0]
        return bool(literal_left and literal_right and (literal_left.startswith(literal_right) or literal_right.startswith(literal_left)))
    return left.startswith(right + "/") or right.startswith(left + "/")


def _argv(check):
    value = check.get("argv", check.get("command", []))
    if isinstance(value, str):
        try:
            return shlex.split(value)
        except ValueError:
            return []
    return [str(item) for item in value] if isinstance(value, list) else []


def _option(argv, name, default=None):
    try:
        return argv[argv.index(name) + 1]
    except (ValueError, IndexError):
        return default


def _ownership_findings(tasks):
    findings = []
    for index, left in enumerate(tasks):
        for right in tasks[index + 1:]:
            overlaps = any(_overlap(a, b) for a in left.get("scope", []) for b in right.get("scope", []))
            if overlaps:
                ids = [left.get("id", ""), right.get("id", "")]
                findings.append(_finding("ownership_conflict", "Task scopes may assign the same source files to different tasks.", ids))
    return findings


def _effective_diff_check(argv):
    if "git" not in argv or "diff" not in argv:
        return True
    args = argv[argv.index("diff") + 1:]
    revisions = [item for item in args if not item.startswith("-")]
    return "--check" in args and len(revisions) >= 2


def _mutation_mapping(argv):
    try:
        plan = json.loads(_option(argv, "--test-plan-json", "{}"))
    except (TypeError, ValueError):
        return {}
    return plan.get("test_commands_by_source", {}) if isinstance(plan, dict) else {}


def _quality_paths(argv):
    if "--paths" not in argv:
        return []
    paths = []
    for item in argv[argv.index("--paths") + 1:]:
        if item.startswith("--"):
            break
        paths.append(item)
    return paths


def _suite_findings(task_id, argv):
    try:
        workers = int(_option(argv, "--workers", "2"))
        coverage = json.loads(_option(argv, "--coverage-json", "[]"))
        test_commands = json.loads(_option(argv, "--test-json", "null"))
    except (TypeError, ValueError):
        workers, coverage, test_commands = 0, [], None
    mapping = _mutation_mapping(argv)
    findings = []
    compatible = bool(_quality_paths(argv)) and 1 <= workers <= 2 and bool(coverage) and bool(test_commands or mapping)
    if not compatible:
        findings.append(_finding("incompatible_batch", "The quality suite needs source paths, coverage commands, mutation tests, and one or two workers.", [task_id]))
    if not isinstance(mapping, dict) or not mapping:
        findings.append(_finding("missing_mutation_mapping", "The quality suite has no explicit source-to-test mapping for mutation checks.", [task_id]))
    return findings


def _check_findings(task, check):
    findings = []
    task_id = task.get("id", "")
    argv = _argv(check)
    kind = str(check.get("kind", "")).lower()
    if not _effective_diff_check(argv):
        findings.append(_finding("ineffective_diff_check", "This git diff check does not use the committed base and candidate revisions.", [task_id]))
    if kind == "mutator":
        mapping = _mutation_mapping(argv)
        if not isinstance(mapping, dict) or not mapping:
            findings.append(_finding("missing_mutation_mapping", "The mutator check has no explicit source-to-test mapping.", [task_id]))
    if kind == "quality-suite":
        findings.extend(_suite_findings(task_id, argv))
    return findings


def bundle_advice(bundle):
    """Return independent warnings about task ownership and check plans."""
    tasks = bundle.get("tasks", []) if isinstance(bundle, dict) else []
    checks = bundle.get("checks", {}) if isinstance(bundle, dict) else {}
    findings = _ownership_findings(tasks)
    for task in tasks:
        for check_id in task.get("checks", []):
            findings.extend(_check_findings(task, checks.get(check_id, {})))
    return {"version": 1, "findings": findings, "test_completeness_certified": False}


def _load_readiness_state(runtime, run_id, attempt_id):
    store = runtime.store
    try:
        with store.read() as db:
            run = store.get(db, "run", run_id)
            attempt = store.get(db, "attempt", attempt_id)
            task = store.get(db, "task", run_id + "/" + attempt["task_id"])
            jobs = [job for job in store.list(db, "job", run_id) if job.get("attempt_id") == attempt_id]
            leases = store.list(db, "cleanup_lease", run_id)
            workspace = store.get(db, "parent_workspace", run["workspace_id"]) if run.get("workspace_id") else None
        return {"run": run, "attempt": attempt, "task": task, "jobs": jobs,
                "leases": leases, "workspace": workspace}, None
    except Exception as exc:
        return None, _finding("state_unavailable", f"Read-only state lookup failed: {type(exc).__name__}.")


def _run_readiness_blockers(state, run_id):
    run = state["run"]
    attempt = state["attempt"]
    blockers = []
    if attempt.get("run_id") != run_id:
        blockers.append(_finding("wrong_run", "The attempt belongs to a different run."))
    if attempt.get("status") not in {"running", "submitted"}:
        blockers.append(_finding("attempt_not_editable", "The attempt is not editable for submission."))
    if run.get("status") != "active":
        blockers.append(_finding("run_not_active", "The run is not active."))
    if run.get("schema_staging"):
        blockers.append(_finding("schema_staging_pending", "Reconcile the pending schema staging intent first."))
    if any(item.get("active") for item in state["leases"]):
        blockers.append(_finding("cleanup_lease_active", "An active cleanup lease blocks submission."))
    workspace = state["workspace"]
    if workspace and workspace.get("status") != "ready":
        blockers.append(_finding("parent_workspace_not_ready", "The parent environment is not ready."))
    return blockers


def _provisional_candidate(runtime, state):
    try:
        with runtime.store.read() as db:
            return runtime._provisional_task(db, state["run"], state["attempt"], state["task"])
    except Exception:
        return False


def _worktree_blockers(tree):
    try:
        require_clean(tree)
        return []
    except Exception:
        return [_finding("worktree_dirty", "Commit or remove all uncommitted changes before submission.")]


def _history_blockers(tree, attempt):
    blockers = []
    try:
        git(tree, "merge-base", "--is-ancestor", attempt["base_commit"], "HEAD")
    except Exception:
        blockers.append(_finding("base_not_ancestor", "The attempt base commit is not an ancestor of the candidate."))
    try:
        merges = git(tree, "rev-list", "--merges", attempt["base_commit"] + "..HEAD")
        if merges:
            blockers.append(_finding("merge_commits", "Submit ordered commits without merge commits."))
    except Exception:
        blockers.append(_finding("candidate_unavailable", "The candidate commit history could not be read."))
    return blockers


def _changed_path_blockers(runtime, state, tree):
    task = state["task"]
    attempt = state["attempt"]
    try:
        changed = changed_paths(tree, attempt["base_commit"])
    except Exception:
        return [_finding("candidate_unavailable", "The candidate file changes could not be read.")], []
    if not changed and not qualification.evidence_only(task) and not _provisional_candidate(runtime, state):
        blocker = _finding("no_candidate_changes", "The candidate contains no committed changes.")
        return [blocker], changed
    if any(not scope_allows(task, path) for path in changed):
        return [_finding("changes_outside_scope", "The candidate changes files outside the task scope.")], changed
    return [], changed


def _candidate_blockers(runtime, state):
    tree = state["attempt"].get("worktree", "")
    if not tree or not Path(tree).is_dir():
        return [_finding("worktree_missing", "The attempt worktree is not available.")], []
    blockers = _worktree_blockers(tree) + _history_blockers(tree, state["attempt"])
    changed_blockers, changed = _changed_path_blockers(runtime, state, tree)
    return blockers + changed_blockers, changed


def _one_check_blocker(runtime, state, check_id, digest, runner):
    jobs = [job for job in state["jobs"] if current_revision(state['task'], job)
            and runtime._current_task_check(job, check_id, digest, runner)]
    try:
        with runtime.store.read() as db:
            accepted = [job for job in jobs if ParentManager(runtime).accepts_check(db, state["run"], job)]
    except Exception:
        accepted = []
    if accepted:
        return None
    return _finding("check_evidence_missing", f"Current passing evidence is missing or invalid for check {check_id}.")


def _red_cycle_blocker(runtime, state, test_digest, digest):
    if qualification.evidence_only(state['task']):
        return None
    if state["task"].get("tdd_exception"):
        return None
    try:
        runtime._require_red_cycle(state["jobs"], test_digest, digest)
        return None
    except Exception:
        return _finding("red_cycle_missing", "A current red-to-green behavior test cycle is missing.")


def _evidence_blockers(runtime, state):
    task = state["task"]
    tree = state["attempt"].get("worktree", "")
    if not tree or not Path(tree).is_dir():
        return []
    try:
        qualification.validate_candidate(state['run'], task, state['attempt'])
        digest, test_digest = fingerprints(tree, [None, task.get("test_paths", [])])
        runner = runner_fingerprint()
    except Exception as exc:
        return [_finding("evidence_unavailable", f"Current check evidence could not be read: {type(exc).__name__}.")]
    blockers = [_one_check_blocker(runtime, state, check_id, digest, runner)
                for check_id in qualification.required_checks(task)]
    blockers = [blocker for blocker in blockers if blocker]
    red_blocker = _red_cycle_blocker(runtime, state, test_digest, digest)
    if red_blocker:
        blockers.append(red_blocker)
    return blockers


def task_readiness(runtime, run_id, attempt_id):
    """Read current submission blockers without changing run state."""
    state, error = _load_readiness_state(runtime, run_id, attempt_id)
    if error:
        blockers = [error]
        changed = []
    else:
        blockers = _run_readiness_blockers(state, run_id)
        candidate, changed = _candidate_blockers(runtime, state)
        blockers.extend(candidate)
        blockers.extend(_evidence_blockers(runtime, state))
    blockers.sort(key=lambda entry: (entry["code"], entry.get("task_ids", [])))
    return {"version": 1, "ready": not blockers, "blockers": blockers,
            "changed_paths": changed,
            "advisory": ["Readiness is advisory. Authoritative submission is required.", "authoritative_submission_required"]}
