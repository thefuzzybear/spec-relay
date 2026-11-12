"""Structured adapters for the pinned UBMode analyzers."""

from contextlib import redirect_stdout
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from .contracts import need
from .workspace import inside

PROJECT = Path(__file__).resolve().parents[2]


def load_tools():
    for name in ("crapper", "dryer", "mutator"):
        source = PROJECT / "vendor" / name / "src"
        if not source.is_dir():
            raise RuntimeError(f"The pinned source is missing: {source}")
        if str(source) not in sys.path:
            sys.path.insert(0, str(source))
    from tree_sitter_language_pack import configure, PackConfig
    configure(PackConfig(cache_dir=str(PROJECT / ".parser-cache")))


def setup_parsers(languages):
    from tree_sitter_language_pack import init, PackConfig
    init(PackConfig(cache_dir=str(PROJECT / ".parser-cache"), languages=languages))
    return {"languages": languages, "cache": str(PROJECT / ".parser-cache")}


def evaluate(tool, data):
    policies = {"crapper": _crap_policy, "dryer": _duplication_policy, "mutator": _mutation_policy}
    if tool not in policies:
        raise ValueError("Unknown quality tool.")
    return {"version": 1, "tool": tool, "status": policies[tool](data), **data}


def evaluate_suite(reports):
    """Build a suite report from all three analyzer reports."""
    names = ("dryer", "crapper", "mutator")
    allowed = {"passed", "failed", "error", "unsupported"}
    if not isinstance(reports, dict) or set(reports) != set(names):
        status = "error"
    elif any(not isinstance(reports[name], dict) or reports[name].get("version") != 1 or
             reports[name].get("tool") != name or reports[name].get("status") not in allowed for name in names):
        status = "error"
    else:
        priority = {"passed": 0, "failed": 1, "unsupported": 2, "error": 3}
        status = max((reports[name]["status"] for name in names), key=priority.get)
    return {"version": 1, "tool": "quality-suite", "status": status, "reports": reports}


def analyze_suite(root, paths, coverage_commands=None, coverage_files=None, test_command=None, timeout=300,
                  workers=2, test_commands_by_source=None):
    """Run each analyzer against one source selection and one fresh coverage bundle."""
    root = Path(root).resolve()
    reports = {}
    try:
        files = _suite_preflight(root, paths, workers)
        if not files:
            return evaluate_suite(_unsupported_suite())
        selected_revision = _selected_revision(root, files)
        declared_coverage, revision, bundle = _suite_coverage(root, coverage_commands, coverage_files, timeout)
        _require_suite_stable(root, files, selected_revision, declared_coverage, revision,
                              "The source tree changed during coverage generation.")
        reports = _run_suite_analyzers(root, files, bundle, test_command, timeout, workers,
                                       test_commands_by_source, selected_revision, declared_coverage, revision)
        return evaluate_suite(reports)
    except InterruptedError:
        raise
    except Exception as exc:
        for name in ("dryer", "crapper", "mutator"):
            reports.setdefault(name, {"version": 1, "tool": name, "status": "error", "error": str(exc)})
        return evaluate_suite(reports)


def _suite_preflight(root, paths, workers):
    need(type(workers) is int and 1 <= workers <= 2,
         "Mutator supports one or two workers until per-worker test databases are isolated.")
    load_tools()
    return _source_files(root, paths)


def _unsupported_suite():
    return {name: {"version": 1, "tool": name, "status": "unsupported",
                   "error": "No supported source files were selected."}
            for name in ("dryer", "crapper", "mutator")}


def _suite_coverage(root, commands, coverage_files, timeout):
    declared = coverage_files or ["coverage/lcov.info"]
    revision = _suite_tree_revision(root, declared)
    bundle = _fresh_coverage(root, commands, declared, timeout)
    return declared, revision, bundle


def _require_suite_stable(root, files, selected_revision, declared, revision, message):
    need(_selected_revision(root, files) == selected_revision and
         _suite_tree_revision(root, declared) == revision, message)


def _run_suite_analyzers(root, files, bundle, test_command, timeout, workers, test_commands,
                         selected_revision, declared, revision):
    reports = {}
    for name in ("dryer", "crapper", "mutator"):
        reports[name] = _suite_analyzer(name, root, files, bundle, test_command, timeout, workers, test_commands)
        if not _suite_is_stable(root, files, selected_revision, declared, revision):
            reports[name] = {"version": 1, "tool": name, "status": "error",
                             "error": "The source changed while quality analysis was running."}
            break
    return _fill_suite_reports(reports)


def _suite_analyzer(name, root, files, bundle, test_command, timeout, workers, test_commands):
    if name == "dryer":
        return _dryer(root, files)
    if name == "crapper":
        return _crapper(root, files, bundle)
    return _mutator(root, files, bundle, test_command, timeout, workers, test_commands)


def _suite_is_stable(root, files, selected_revision, declared, revision):
    return (_selected_revision(root, files) == selected_revision and
            _suite_tree_revision(root, declared) == revision)


def _fill_suite_reports(reports):
    for name in ("dryer", "crapper", "mutator"):
        reports.setdefault(name, {"version": 1, "tool": name, "status": "error",
                                  "error": "The suite stopped before this analyzer ran."})
    return reports


def _crap_policy(data):
    status = "passed"
    entries = data.get("entries", [])
    if not entries:
        status = "unsupported"
    elif any(entry.get("coverage") is None or entry.get("crap") is None for entry in entries):
        status = "error"
    elif any(entry["crap"] >= 10 for entry in entries):
        status = "failed"
    return status


def _duplication_policy(data):
    if data.get("warnings"):
        return "error"
    if data.get("entries_count", 1) == 0:
        return "unsupported"
    return "failed" if any(entry["score"] >= 0.8 for entry in data.get("candidates", [])) else "passed"


def _mutation_policy(data):
    outcomes = data.get("outcomes", [])
    if not outcomes:
        return "unsupported"
    if any(entry["status"] in {"invalid", "timeout", "error"} for entry in outcomes):
        return "error"
    return "failed" if any(entry["status"] != "killed" for entry in outcomes) else "passed"


def _run_commands(commands, root, timeout):
    for command in commands:
        need(isinstance(command, list) and command and all(isinstance(arg, str) for arg in command), "Use an argument vector for each coverage command.")
        result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=timeout)
        if result.stdout:
            print(result.stdout, file=sys.stderr)
        if result.stderr:
            print(result.stderr, file=sys.stderr)
        need(result.returncode == 0, "The coverage command failed.")


def _fresh_coverage(root, commands, files, timeout):
    need(commands, "Configure coverage commands. Existing reports cannot certify the current source.")
    started = time.time_ns()
    _run_commands(commands, root, timeout)
    for name in files:
        path = inside(root, name)
        need(path.is_file() and path.stat().st_mtime_ns >= started, f"A fresh coverage report is missing: {name}")
    # Only explicitly selected fresh reports enter the coverage bundle.
    from crapper.coverage import load_bundle
    directory = tempfile.TemporaryDirectory()
    try:
        for name in files:
            destination = Path(directory.name) / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(inside(root, name), destination)
        return load_bundle(Path(directory.name))
    finally:
        directory.cleanup()


def _source_files(root, paths):
    from crapper.discover import iter_source_files
    files = iter_source_files([inside(root, name) for name in paths])
    for path in files:
        need(path.resolve().is_relative_to(root), "A source path escapes the repository.")
    return files


def _crapper(root, files, bundle):
    from crapper.discover import language_of
    from crapper.languages import functions_in_file
    from crapper.crap import make_entry, sort_entries
    bundle.bind_sources([path.relative_to(root).as_posix() for path in files])
    missing, entries = [], []
    for path in files:
        relative = path.relative_to(root).as_posix()
        source = path.read_text(encoding="utf-8", errors="replace")
        for function in functions_in_file(language_of(path), source, relative, str(root)):
            percent = bundle.percent_for(function)
            if percent is None:
                missing.append({"file": function.path, "function": function.name})
            else:
                entries.append(make_entry(function, percent))
    if missing:
        return {"version": 1, "tool": "crapper", "status": "error", "missing_coverage": missing}
    return evaluate("crapper", {"entries": [asdict(entry) for entry in sort_entries(entries)]})


def _dryer(root, files):
    from dryer.scan import scan_files, find_duplicates
    entries, warnings = scan_files(files, root, min_lines=4, min_nodes=20)
    return evaluate("dryer", {"entries_count": len(entries), "warnings": warnings,
                              "candidates": [asdict(entry) for entry in find_duplicates(entries, threshold=0.8)]})


_REVISION_SKIP = {
    ".git", ".venv", "venv", "node_modules", "target", "dist", "build", "out",
    "coverage", ".metrics", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".parser-cache", ".next",
}


def _tree_revision(root):
    return _tree_revision_excluding(root, set())


def _suite_tree_revision(root, coverage_files):
    root = Path(root).resolve()
    excluded = set()
    for filename in coverage_files:
        path = Path(filename)
        resolved = path.resolve() if path.is_absolute() else (root / path).resolve()
        try:
            relative = resolved.relative_to(root).as_posix()
        except ValueError:
            continue
        excluded.add(relative)
    return _tree_revision_excluding(root, excluded)


def _tree_revision_excluding(root, excluded):
    digest = hashlib.sha256()
    root = Path(root).resolve()
    for directory, names, filenames in os.walk(root, followlinks=False):
        for name in sorted(names):
            path = Path(directory) / name
            if path.is_symlink():
                relative = path.relative_to(root).as_posix()
                digest.update(relative.encode("utf-8") + b"\0link:" + os.fsencode(os.readlink(path)) + b"\0")
        names[:] = sorted(name for name in names if name not in _REVISION_SKIP)
        for name in sorted(filenames):
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            if relative in excluded:
                continue
            if name == ".coverage":
                continue
            digest.update(relative.encode("utf-8") + b"\0")
            if path.is_symlink():
                digest.update(b"link:" + os.fsencode(os.readlink(path)))
            else:
                digest.update(b"file:")
                with path.open("rb") as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(block)
            digest.update(b"\0")
    return digest.hexdigest()


def _selected_revision(root, files):
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.relative_to(root).as_posix().encode("utf-8") + b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _mutation_validation_key(root, path, command, cwd, workers, tree_revision):
    digest = hashlib.sha256()
    digest.update(tree_revision.encode())
    digest.update(path.relative_to(root).as_posix().encode("utf-8") + b"\0")
    digest.update(path.read_bytes())
    digest.update(json.dumps(command, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    digest.update(cwd.relative_to(root).as_posix().encode("utf-8") + b"\0")
    digest.update(str(workers).encode("ascii"))
    return digest.hexdigest()


def _baseline_key(command, cwd):
    command_key = ("sh", command) if isinstance(command, str) else ("argv", *command)
    return command_key, str(cwd)


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _mutator(root, files, bundle, command, timeout, workers, test_commands_by_source=None):
    from crapper.discover import language_of
    from mutator.coverage import _lookup, _covered_from_pairs, _go_lines
    from mutator.engine import mutate_file
    from mutator.runner import CommandRunner
    from mutator.runner import test_plan
    need(1 <= workers <= 2, "Mutator supports one or two workers until per-worker test databases are isolated.")
    need(test_commands_by_source is None or isinstance(test_commands_by_source, dict),
         "Provide a source-to-test-command object.")
    test_commands_by_source = test_commands_by_source or {}
    need(command or test_commands_by_source, "Configure mutation test commands.")
    if test_commands_by_source:
        selected = {path.relative_to(root).as_posix() for path in files}
        need(set(test_commands_by_source) == selected,
             "Configure exactly one mutation test command for every selected source file.")
        for argv in test_commands_by_source.values():
            need(isinstance(argv, list) and argv and all(isinstance(arg, str) and arg for arg in argv),
                 "Use an argument vector for each source file's mutation tests.")
    if command:
        need(isinstance(command, list) and command and all(isinstance(arg, str) and arg for arg in command),
             "Configure an explicit mutation test argument vector.")
    runner = CommandRunner(inherit_process_group=True)
    outcomes = []
    baselines = {}
    tree_revision = _tree_revision(root)
    file_runs = []
    stage_started_at = _utc_now()
    stage_started = time.monotonic()
    for path in files:
        file_started_at = _utc_now()
        file_started = time.monotonic()
        language = language_of(path)
        if language == "java":
            return {"version": 1, "tool": "mutator", "status": "unsupported", "error": "The adapter needs a Java line-coverage mapping."}
        relative = path.relative_to(root).as_posix()
        test_command = test_commands_by_source.get(relative, command)
        need(test_command, f"Configure mutation tests for {relative}.")
        resolved_command, cwd = test_plan(root, path, language, test_command)
        baseline_key = _baseline_key(resolved_command, cwd)
        if baseline_key not in baselines:
            baseline = runner.run(resolved_command, cwd, timeout)
            tail = "\n".join(baseline.output.splitlines()[-20:])
            baselines[baseline_key] = (baseline.code == 0, baseline.seconds, tail)
        ok, _seconds, tail = baselines[baseline_key]
        need(ok, f"Mutation test baseline failed for {relative}." + (f"\n{tail}" if tail else ""))
        lines = _go_lines(bundle.go_profile, path.as_posix()) if language == "go" else _covered_from_pairs(_lookup(bundle.lcov, path.as_posix()))
        validation_key = _mutation_validation_key(root, path, resolved_command, cwd, workers, tree_revision)
        with redirect_stdout(sys.stderr):
            result = mutate_file(
                path, root, runner=runner, covered_lines=lines, ignore_coverage=False,
                mutate_all=False, lines=None, test_command=resolved_command, timeout_factor=10,
                mutation_warning=100, baselines=baselines, max_workers=workers,
                validation_key=validation_key,
            )
        need(not result.baseline_failed and not result.skipped, result.baseline_message or result.skipped or "Mutation baseline failed.")
        file_outcomes = [
            {"site": asdict(site), "status": result.statuses.get(site.mutation_id, "error")}
            for site in result.sites
        ]
        outcomes.extend(file_outcomes)
        status_counts = {}
        for outcome in file_outcomes:
            status = outcome["status"]
            status_counts[status] = status_counts.get(status, 0) + 1
        file_runs.append({
            "file": relative,
            "started_at": file_started_at,
            "finished_at": _utc_now(),
            "duration_seconds": round(time.monotonic() - file_started, 3),
            "mutants_total": len(file_outcomes),
            "reused_killed_mutants": result.reused_mutations,
            "status_counts": status_counts,
        })
        print(f"Measured {path.relative_to(root)}", file=sys.stderr, flush=True)
    return evaluate("mutator", {
        "outcomes": outcomes,
        "files": file_runs,
        "timing": {
            "started_at": stage_started_at,
            "finished_at": _utc_now(),
            "duration_seconds": round(time.monotonic() - stage_started, 3),
        },
        "baseline_runs": len(baselines),
        "baseline_seconds": round(sum(value[1] for value in baselines.values()), 3),
        "cache_policy": "Killed mutants are reused only when the full source-tree revision, test command, and worker count match. Survivors are rerun.",
        "worker_limit": workers,
        "test_commands_by_source": sorted(test_commands_by_source),
    })


def analyze(tool, root, paths, coverage_commands=None, coverage_files=None, test_command=None, timeout=300, workers=2,
            test_commands_by_source=None):
    try:
        root = Path(root).resolve()
        if tool == "mutator":
            need(type(workers) is int and 1 <= workers <= 2,
                 "Mutator supports one or two workers until per-worker test databases are isolated.")
        if tool in {"crapper", "mutator"}:
            need(coverage_commands, "Configure coverage commands. Existing reports cannot certify the current source.")
        load_tools()
        files = _source_files(root, paths)
        if not files:
            return {"version": 1, "tool": tool, "status": "unsupported", "error": "No supported source files were selected."}
        if tool == "dryer":
            return _dryer(root, files)
        bundle = _fresh_coverage(root, coverage_commands, coverage_files or ["coverage/lcov.info"], timeout)
        if tool == "crapper":
            return _crapper(root, files, bundle)
        if tool == "mutator":
            need(test_commands_by_source is None or isinstance(test_commands_by_source, dict),
                 "Provide a source-to-test-command object.")
            commands = test_commands_by_source or {}
            if commands:
                selected = {path.relative_to(root).as_posix() for path in files}
                need(set(commands) == selected, "Configure exactly one mutation test command for every selected source file.")
            return _mutator(root, files, bundle, test_command, timeout, workers, commands)
        raise ValueError("Unknown quality tool.")
    except Exception as exc:
        return {"version": 1, "tool": tool, "status": "error", "error": str(exc)}
