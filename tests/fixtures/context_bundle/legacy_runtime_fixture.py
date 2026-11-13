"""Prove the pinned 0.6 runtime cannot write the isolated context profile."""

from contextlib import closing
import hashlib
import io
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile


LEGACY_SOURCE_COMMIT = "87cdad169bfdee4ed4691d02ddf6c7e93d6b6e88"
PROFILE_DATABASE = "state.sqlite3"


def _digest_tree(root):
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*") if path.is_file()
    }


def _profile_tree(root):
    tree = _digest_tree(root)
    tree.pop(PROFILE_DATABASE, None)
    wal = root / (PROFILE_DATABASE + "-wal")
    if wal.is_file() and wal.stat().st_size == 0:
        tree.pop(PROFILE_DATABASE + "-wal", None)
    return tree


def _database_state(path):
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        schema = tuple(db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
        table_names = tuple(row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"))
        tables = tuple((name, tuple(db.execute(f'SELECT * FROM "{name}" ORDER BY rowid'))) for name in table_names)
        journal_mode = db.execute("PRAGMA journal_mode").fetchone()[0]
    return schema, tables, journal_mode, hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _pinned_source(destination):
    repository = Path(__file__).resolve().parents[3]
    actual = subprocess.check_output(["git", "-C", str(repository), "rev-parse", LEGACY_SOURCE_COMMIT], text=True).strip()
    if actual != LEGACY_SOURCE_COMMIT:
        raise AssertionError("The pinned 0.6 source object is unavailable or changed.")
    archive = subprocess.check_output(["git", "-C", str(repository), "archive", "--format=tar", LEGACY_SOURCE_COMMIT, "src"])
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as bundle:
        bundle.extractall(destination)
    source = Path(destination) / "src"
    if not (source / "ub_execute" / "runtime.py").is_file():
        raise AssertionError("The pinned source archive does not contain the old runtime.")
    return source


def _seed_nonempty_context_state(db_path):
    source = Path(__file__).resolve().parents[3] / "src"
    sys.path.insert(0, str(source))
    from ub_execute.context_bundle.storage import BundleStore

    store = BundleStore(db_path)
    before = store.put_artifact(b"seeded before snapshot", "application/octet-stream")
    packet = store.put_artifact({"packet_id": "seeded-packet"}, "application/vnd.spec-relay.packet+json")
    store.append_event("workspace", 0, "fixture_seed", {"before": before})
    store.revoke_authority_receipt("seeded-revoked-receipt")
    store.resolve_authority_grant(
        "seed-grant", "seeded-active-receipt",
        fresh_admission=lambda permission: {"principal_id": "host:fixture", "issuer": "fixture-host", "request_digest": "a" * 64},
    )
    store.begin_capture(
        "seed-capture", {"key": "seed-capture", "actor": {"principal_id": "host:fixture", "issuer": "fixture-host"}},
        before, packet, store.read_head("workspace").digest, "fixture-host-lease",
        {"principal_id": "host:fixture", "issuer": "fixture-host"},
    )
    return store


def _sidecar_state(root):
    return {
        path.name: (path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest())
        for path in root.glob(PROFILE_DATABASE + "-*") if path.is_file()
    }


def _strict_sidecar_state(sidecars):
    return {name: data for name, data in sidecars.items() if not (name == PROFILE_DATABASE + "-wal" and data[0] == 0)}


def _only_empty_wal(sidecars):
    return all(name == PROFILE_DATABASE + "-wal" and size == 0 for name, (size, _) in sidecars.items())


def _close_inspector_shm(root):
    """Remove only the inspector's transient SHM file after all connections close."""
    shared_memory = root / (PROFILE_DATABASE + "-shm")
    if shared_memory.exists():
        shared_memory.unlink()


def assert_legacy_barrier(root):
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    db_path = root / PROFILE_DATABASE
    store = _seed_nonempty_context_state(db_path)
    from ub_execute.context_bundle.compatibility import install_legacy_barrier

    install_legacy_barrier(db_path)
    database_before = _database_state(db_path)
    _close_inspector_shm(root)
    tree_before = _profile_tree(root)
    sidecars_before = _sidecar_state(root)
    source_root = root.parent / ("pinned-legacy-source-" + root.name)
    source_root.mkdir(parents=True, exist_ok=True)
    source = _pinned_source(source_root)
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
            raise AssertionError("The pinned old runtime crossed the context profile barrier.")
        if "views may not be indexed" not in result.stderr:
            raise AssertionError(f"The pinned old runtime failed outside the schema barrier: {result.stderr}")
        current_head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        sidecars = _sidecar_state(root)
        current_database = _database_state(db_path)
        _close_inspector_shm(root)
        current_tree = _profile_tree(root)
        sidecars_match = _strict_sidecar_state(sidecars_before) == _strict_sidecar_state(sidecars)
        if current_tree != tree_before or current_database != database_before or not _only_empty_wal(sidecars) or not sidecars_match:
            changed_tree = sorted(set(current_tree) ^ set(tree_before) | {key for key in current_tree.keys() & tree_before.keys() if current_tree[key] != tree_before[key]})
            raise AssertionError(
                "The pinned old runtime changed canonical profile state: "
                f"tree={current_tree != tree_before}, database={current_database != database_before}, "
                f"tree_paths={changed_tree}, sidecars={sidecars}, baseline_sidecars={sidecars_before}."
            )
        if current_head != head_before or _digest_tree(repo) != repo_before:
            raise AssertionError("The pinned old runtime changed Git or worktree state.")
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
        "pinned_source_commit": LEGACY_SOURCE_COMMIT,
        "constructor_blocked": True,
        "profile_unchanged": _profile_tree(root) == tree_before and _database_state(db_path) == database_before,
        "git_unchanged": subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip() == head_before and _digest_tree(repo) == repo_before,
        "legacy_fixture_passed": True,
    }
