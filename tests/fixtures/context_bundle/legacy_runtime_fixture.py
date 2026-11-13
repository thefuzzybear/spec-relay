"""Run the pinned legacy Store against an isolated context profile path."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sqlite3
import sys


def _digest_tree(root):
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*") if path.is_file()
    }


def _database_state(path):
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
        schema = tuple(db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
        records = tuple(db.execute("SELECT record_id,record_json FROM context_records ORDER BY record_id"))
        events = tuple(db.execute("SELECT event_id,event_json FROM context_events ORDER BY event_id"))
        spans = tuple(db.execute("SELECT span_id,span_json FROM context_tool_spans ORDER BY span_id"))
        journal_mode = db.execute("PRAGMA journal_mode").fetchone()[0]
    return schema, records, events, spans, journal_mode


def _non_database_tree(root):
    return {key: value for key, value in _digest_tree(root).items() if not key.endswith((".sqlite3", "-wal", "-shm"))}


def assert_legacy_barrier(root):
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    db_path = root / "state.sqlite3"
    from ub_execute.context_bundle.compatibility import install_legacy_barrier
    from ub_execute.context_bundle.storage import BundleStore

    BundleStore(db_path)
    install_legacy_barrier(db_path)
    database_before = _database_state(db_path)
    tree_before = _non_database_tree(root)
    source = Path.cwd() / "src"
    repo = root.parent / ("legacy-repo-" + root.name)
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "spec.md").write_text("legacy fixture specification\n")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "fixture@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Legacy Fixture"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "spec.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "fixture"], check=True)
    head_before = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    repo_before = _digest_tree(repo)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(source)
    scripts = (
        f"from ub_execute.runtime import Runtime; Runtime(r).run_create({{'repository':{str(repo)!r},'spec':{str(repo / 'spec.md')!r}}}, 'legacy attempt')",
        "from ub_execute.runtime import Runtime; Runtime(r).task_claim('legacy-run', 'legacy-task', '/legacy-agent', 'legacy attempt')",
        "from ub_execute.runtime import Runtime; Runtime(r).run_complete('legacy-run', 'legacy attempt')",
        "from ub_execute.store import Store; Store(r)",
    )
    for action in scripts:
        result = subprocess.run(
            [sys.executable, "-c", f"from pathlib import Path; r=Path({str(root)!r}); {action}"],
            env=env, capture_output=True, text=True,
        )
        if result.returncode == 0:
            raise AssertionError("The old runtime crossed the context profile barrier.")
        if "views may not be indexed" not in result.stderr:
            raise AssertionError(f"The old runtime failed outside the expected schema barrier: {result.stderr}")
        current_head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        current_tree = _non_database_tree(root)
        current_database = _database_state(db_path)
        sidecars = tuple((path.name, path.stat().st_size) for path in root.glob("state.sqlite3-*") if path.is_file())
        if current_tree != tree_before or current_database != database_before or any(size for _, size in sidecars):
            raise AssertionError(f"The old runtime changed context profile state: tree={current_tree != tree_before}, database={current_database != database_before}, sidecars={sidecars}.")
        if current_head != head_before or _digest_tree(repo) != repo_before:
            raise AssertionError("The old runtime changed Git or worktree state.")
    legacy = root.parent / ("legacy-independent-" + root.name)
    legacy_script = """from ub_execute.runtime import Runtime
from ub_execute.store import Store
from pathlib import Path
r=Runtime(Path(%r))
s=r.store
with s.transaction() as db:
    s.put(db, 'run', {'id':'legacy-ok','status':'active'})
    s.event(db, 'legacy-ok', 'legacy_fixture', 'fixture', {})
with s.read() as db:
    assert s.get(db, 'run', 'legacy-ok')['status']=='active'
""" % str(legacy)
    legacy_result = subprocess.run([sys.executable, "-c", legacy_script], env=env, capture_output=True, text=True)
    if legacy_result.returncode:
        raise AssertionError(legacy_result.stderr)
    return {
        "constructor_blocked": True,
        "profile_unchanged": _non_database_tree(root) == tree_before and _database_state(db_path) == database_before and all(path.stat().st_size == 0 for path in root.glob("state.sqlite3-*")),
        "git_unchanged": subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip() == head_before and _digest_tree(repo) == repo_before,
        "legacy_fixture_passed": True,
    }
