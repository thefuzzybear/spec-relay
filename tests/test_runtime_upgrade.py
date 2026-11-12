import tempfile
import time
import unittest
from pathlib import Path
import sys
import sqlite3

SOURCE = str(Path(__file__).resolve().parents[1] / "src")
sys.path.insert(0, SOURCE)

import ub_execute.runtime as runtime_module
from ub_execute.runtime import Runtime
from ub_execute.store import Store
from ub_execute.tools import catalog


class RuntimeUpgradeTests(unittest.TestCase):
    def test_runtime_import_uses_candidate_source(self):
        self.assertTrue(Path(runtime_module.__file__).resolve().is_relative_to(Path(SOURCE).resolve()))

    def test_catalog_returns_independent_copies(self):
        first = catalog()
        first[0]["inputSchema"]["properties"]["damaged"] = {"type": "string"}
        second = catalog()
        self.assertNotIn("damaged", second[0]["inputSchema"]["properties"])

    def test_job_status_uses_read_path_when_no_reconciliation_is_needed(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime(directory)
            job = {
                "id": "job-fast", "run_id": "run-fast", "attempt_id": "attempt-fast",
                "check_id": "unit", "phase": "green", "status": "running",
                "worktree": directory, "directory": directory, "created_at": time.time(),
            }
            with runtime.store.transaction() as db:
                runtime.store.put(db, "job", job)
            transactions = 0
            reads = 0
            original_transaction = runtime.store.transaction
            original_read = runtime.store.read

            def tracked_transaction():
                nonlocal transactions
                transactions += 1
                return original_transaction()

            def tracked_read():
                nonlocal reads
                reads += 1
                return original_read()

            runtime.store.transaction = tracked_transaction
            runtime.store.read = tracked_read
            result = runtime.job_status("job-fast")
            self.assertEqual(result["status"], "running")
            self.assertEqual(reads, 1)
            self.assertEqual(transactions, 0)

    def test_job_query_uses_matching_json_expression_index(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            with store.read() as db:
                indexes = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='index'")}
                if "objects_job_attempt_id" not in indexes:
                    self.skipTest("SQLite JSON indexes are not available")
                plan = db.execute(
                    "EXPLAIN QUERY PLAN SELECT data FROM objects WHERE kind='job' AND run_id=? "
                    "AND CASE WHEN json_valid(data) "
                    "THEN json_extract(data, '$.attempt_id') END=? ORDER BY rowid",
                    ("r", "a"),
                ).fetchall()
            self.assertTrue(any("objects_job_attempt_id" in row[3] for row in plan), plan)

    def test_store_reinitializes_after_same_path_database_truncation(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            path = store.path
            path.write_bytes(b"")
            repaired = Store(directory)
            with repaired.transaction() as db:
                repaired.put(db, "job", {"id": "after-repair", "run_id": "r", "status": "queued"})
            with repaired.read() as db:
                jobs = repaired.list_jobs(db, "r")
            self.assertEqual([job["id"] for job in jobs], ["after-repair"])

    def test_job_list_filters_before_decoding_unrelated_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            with store.transaction() as db:
                store.put(db, "job", {"id": "wanted", "run_id": "r", "attempt_id": "a", "status": "queued"})
                store.put(db, "job", {"id": "also-in-run", "run_id": "r", "attempt_id": "b", "status": "queued"})
                store.put(db, "job", {"id": "other", "run_id": "elsewhere", "status": "queued"})
                db.execute("UPDATE objects SET data='not-json' WHERE id='other'")
            with store.read() as db:
                jobs = store.list_jobs(db, "r", attempt_id="a")
            self.assertEqual([job["id"] for job in jobs], ["wanted"])


if __name__ == "__main__":
    unittest.main()
