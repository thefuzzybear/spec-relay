"""Detached check worker. Command output stays outside the source tree."""

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from contextlib import nullcontext

from .store import Store, WorkflowError
from .workspace import fingerprint
from .processes import held_lock
from .provenance import runner_fingerprint
from .parent import ParentManager
from .telemetry import Recorder
from types import SimpleNamespace


def _interrupt(signum, frame):
    raise InterruptedError("The check was cancelled.")


def _command_result(job, store, recorder=None):
    directory = Path(job["directory"])
    substitutions = {"{python}": sys.executable, "{worktree}": job["worktree"], "{artifacts}": str(directory)}
    argv = [substitutions.get(arg, arg) for arg in job["check"]["argv"]]
    environment = ParentManager(SimpleNamespace(store=store)).worker_environment(job)
    from .qualification import command_environment
    command_environment(job, environment)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["UB_EXECUTE_ARTIFACTS"] = str(directory)
    process = None
    with held_lock(directory / "command.lock") as command_lock, (directory / "stdout.log").open("wb") as output, (directory / "stderr.log").open("wb") as error:
        try:
            command_span = recorder.span("command", job.get("run_id"), operation="check_command", phase="command", task_id=job.get("task_id"), check_id=job.get("check_id")) if recorder else nullcontext()
            with command_span as timing:
                process = subprocess.Popen(argv, cwd=job["worktree"], stdout=output, stderr=error, env=environment,
                                           start_new_session=True, pass_fds=(command_lock.fileno(),))
                with store.transaction() as db:
                    current = store.get(db, "job", job["id"])
                    current.update(command_pid=process.pid)
                    job.update(command_pid=process.pid)
                    store.put(db, "job", current)
                code = process.wait(timeout=job["check"]["timeout_seconds"])
                if code != 0 and timing is not None:
                    timing.mark_failed()
            status = "passed" if code == 0 else "failed"
        except subprocess.TimeoutExpired:
            status, code = "timeout", None
        except InterruptedError:
            status, code = "cancelled", None
        except OSError as exc:
            status, code = "error", None
            job["error"] = str(exc)
        finally:
            _stop_process(process)
    job.update(status=status, exit_code=code)
    return job


def _stop_process(process):
    if process is not None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()


def execute(job, store, recorder=None):
    job = _command_result(job, store, recorder)
    from .qualification import command_result
    command_result(job)
    if job["check"].get("kind", "test") in {"crapper", "dryer", "mutator", "quality-suite"}:
        _quality_result(job)
    return job


def _quality_result(job):
    if job["status"] not in {"passed", "failed"}:
        return
    try:
        report = _read_quality_report(job)
        job["report"] = report
        job["status"] = report["status"] if report["status"] in {"passed", "failed", "error", "unsupported"} else "error"
        if job["exit_code"] != 0 and job["status"] == "passed":
            job["status"] = "error"
    except (OSError, ValueError, KeyError) as exc:
        job.update(status="error", error=str(exc))


def _read_quality_report(job):
    report = json.loads((Path(job["directory"]) / "stdout.log").read_text())
    kind = job["check"]["kind"]
    valid = report.get("version") == 1 and report.get("tool") == kind
    if valid and kind == "quality-suite":
        valid = _valid_quality_suite(report)
    if not valid:
        raise WorkflowError("The quality report has an invalid schema.")
    return report


def _valid_quality_suite(report):
    reports = report.get("reports")
    allowed = {"passed", "failed", "error", "unsupported"}
    if not isinstance(reports, dict) or set(reports) != {"dryer", "crapper", "mutator"}:
        return False
    if not all(_valid_suite_child(name, item, allowed) for name, item in reports.items()):
        return False
    return report.get("status") == _suite_status(reports, allowed)


def _valid_suite_child(name, item, allowed):
    return (isinstance(item, dict) and type(item.get("version")) is int and item["version"] == 1
            and item.get("tool") == name and item.get("status") in allowed
            and _quality_child_matches(name, item))


def _suite_status(reports, allowed):
    priority = {"passed": 0, "failed": 1, "unsupported": 2, "error": 3}
    return max((item["status"] for item in reports.values()), key=priority.get)


def _quality_child_matches(name, report):
    from .quality import evaluate
    if name == "crapper" and "missing_coverage" in report:
        return report["status"] == "error"
    data = _quality_child_data(name, report)
    if data is None:
        return report["status"] != "passed"
    try:
        return evaluate(name, data)["status"] == report["status"]
    except (KeyError, TypeError, ValueError):
        return False


def _quality_child_data(name, report):
    from .quality import evaluate
    if name == "dryer" and all(key in report for key in ("entries_count", "warnings", "candidates")):
        return {key: report[key] for key in ("entries_count", "warnings", "candidates")}
    elif name == "crapper" and isinstance(report.get("entries"), list):
        return {"entries": report["entries"]}
    elif name == "mutator" and isinstance(report.get("outcomes"), list):
        return {"outcomes": report["outcomes"]}
    return None


def run_job(state, job_id, performance_details=False, launched_at_monotonic=None):
    directory = Path(state) / "jobs" / job_id
    previous = signal.getsignal(signal.SIGTERM)
    try:
        with held_lock(directory / "worker.lock"):
            _run_job_locked(state, job_id, performance_details, launched_at_monotonic)
    finally:
        signal.signal(signal.SIGTERM, previous)


def _timed_phase(job, name, operation):
    started_at, started = time.time(), time.perf_counter()
    try:
        return operation()
    finally:
        job.setdefault("timing", {})[name] = {
            "started_at": started_at, "finished_at": time.time(),
            "duration_ms": round((time.perf_counter() - started) * 1000, 3),
        }


def _run_job_locked(state, job_id, performance_details=False, launched_at_monotonic=None):
    store = Store(state)
    recorder = Recorder(store, performance_details)
    store.recorder = recorder
    manager = ParentManager(SimpleNamespace(store=store))
    signal.signal(signal.SIGTERM, _interrupt)
    with store.transaction() as db:
        job = store.get(db, "job", job_id)
        run = store.get(db, "run", job["run_id"])
        if job["status"] != "queued":
            manager.release_check(db, job)
            store.put(db, "job", job)
            return
        if run["status"] != "active":
            job["status"] = "cancelled"
            manager.release_check(db, job)
            store.put(db, "job", job)
            return
        job.update(status="running", pid=os.getpid(), started_at=time.time())
        store.put(db, "job", job)
    try:
        if performance_details and launched_at_monotonic is not None:
            with recorder.span_since("queue", launched_at_monotonic, job.get("run_id"), operation="check_queue", phase="command", task_id=job.get("task_id"), check_id=job.get("check_id")):
                pass
        reason = _timed_phase(job, "preflight", lambda: _invalid_reason(store, manager, run, job, recorder))
        if reason:
            job.update(status='invalidated', error=reason + ' before the check started.')
        else:
            command = (lambda: execute(job, store, recorder)) if performance_details else (lambda: execute(job, store))
            job = _timed_phase(job, "command", command)
            reason = _timed_phase(job, "postflight", lambda: _invalid_reason(store, manager, run, job, recorder))
            if reason:
                job.update(status='invalidated', error=reason + ' during the check.')
    except (Exception, InterruptedError) as exc:
        job.update(status="error", error=str(exc))
    job["finished_at"] = time.time()
    with store.transaction() as db:
        current = store.get(db, "job", job_id)
        if current["status"] == "cancelled":
            job["status"] = "cancelled"
        if job['status'] == 'passed':
            with recorder.span("validation", job.get("run_id"), operation="final_attestation", phase="validation", task_id=job.get("task_id"), check_id=job.get("check_id")):
                manager.attest_check(db,run,job)
        manager.release_check(db, job)
        store.put(db, "job", job)
        store.event(db, job["run_id"], "check_finished", "The check worker recorded its result.",
                    {"job_id": job_id, "status": job["status"]})



def _invalid_reason(store, manager, run, job, recorder=None):
    with store.transaction() as db:
        with (recorder.span("validation", job.get("run_id"), operation="lease", phase="validation", task_id=job.get("task_id"), check_id=job.get("check_id")) if recorder else nullcontext()) as lease_timing:
            cleanup_blocked = any(item.get('active') for item in store.list(db, 'cleanup_lease', run['id']))
            lease_valid = manager.check_lease(db,run,job)
            if (cleanup_blocked or not lease_valid) and lease_timing is not None:
                lease_timing.mark_failed()
        if cleanup_blocked:
            return 'A cleanup lease blocks this check'
        if not lease_valid:
            return 'The environment lease changed'
        with (recorder.span("validation", job.get("run_id"), operation="environment", phase="validation", task_id=job.get("task_id"), check_id=job.get("check_id")) if recorder else nullcontext()) as environment_timing:
            environment_valid = manager.validate_evidence(db, run, job.get('environment'))
            if not environment_valid and environment_timing is not None:
                environment_timing.mark_failed()
        if not environment_valid:
            return 'The parent environment changed'
    with (recorder.span("validation", job.get("run_id"), operation="runner_fingerprint", phase="validation", task_id=job.get("task_id"), check_id=job.get("check_id")) if recorder else nullcontext()) as runner_timing:
        runner_changed = runner_fingerprint() != job.get('runner_fingerprint')
        if runner_changed and runner_timing is not None:
            runner_timing.mark_failed()
    if runner_changed:
        return 'The runtime changed'
    with (recorder.span("validation", job.get("run_id"), operation="source_fingerprint", phase="validation", task_id=job.get("task_id"), check_id=job.get("check_id")) if recorder else nullcontext()) as source_timing:
        source_changed = fingerprint(job['worktree']) != job['fingerprint']
        if source_changed and source_timing is not None:
            source_timing.mark_failed()
    if source_changed:
        return 'The source changed'
    return None

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--job", required=True)
    parser.add_argument("--performance-details", action="store_true")
    parser.add_argument("--launched-at-monotonic", type=float)
    args = parser.parse_args()
    run_job(args.state, args.job, args.performance_details, args.launched_at_monotonic)


if __name__ == "__main__":
    main()
