"""Exercise the disposable task dashboard through HTTP and SQLite."""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import json
import re
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import urlencode


FIXTURE = Path(__file__).parent / "fixtures/context_app/task_status_dashboard"
_spec = importlib.util.spec_from_file_location("task_status_dashboard_server", FIXTURE / "server.py")
_server_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_server_module)


class ContextAppFixtureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="task-dashboard-")
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "fixture.sqlite3"
        self.server = None
        self.thread = None

    def start(self, **kwargs):
        self.server = _server_module.create_server("127.0.0.1", 0, database_path=self.database, **kwargs)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        return self.server.server_address[1]

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=2)
            self.server = None

    def request(self, method, path, *, role="viewer", body=None, headers=None):
        port = self.server.server_address[1]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        request_headers = dict(headers or {})
        if role is not None:
            request_headers["X-Fixture-Role"] = role
        if body is not None:
            request_headers["Content-Type"] = "application/json"
            body = json.dumps(body, ensure_ascii=True).encode("utf-8")
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        raw = response.read()
        result = (response.status, json.loads(raw) if raw else None, response.getheader("X-Correlation-ID"))
        connection.close()
        return result

    def rows(self):
        import sqlite3
        with sqlite3.connect(self.database) as connection:
            return connection.execute(
                "SELECT id,title,status,created_at,updated_at FROM tasks ORDER BY id"
            ).fetchall()

    def test_seed_filters_unicode_paging_and_build_ids(self):
        self.start()
        status, info, correlation = self.request("GET", "/api/build-info")
        self.assertEqual(200, status)
        self.assertTrue(correlation)
        self.assertEqual({"frontend_build_id", "backend_build_id", "fixture_build_id"},
                         set(info) - {"correlation_id"})
        self.assertEqual(
            {"frontend_build_id": _manifest_sha(("static/index.html", "static/app.js", "static/style.css")),
             "backend_build_id": _manifest_sha(("server.py", "schema.sql")),
             "fixture_build_id": _fixture_sha()},
            {key: info[key] for key in ("frontend_build_id", "backend_build_id", "fixture_build_id")},
        )
        self.assertEqual(200, self.request("GET", "/api/tasks?status=open&title=Inbox")[0])
        self.assertEqual([1], [item["id"] for item in self.request("GET", "/api/tasks?status=open&title=Inbox")[1]["items"]])
        self.assertEqual([1, 3], [item["id"] for item in self.request("GET", "/api/tasks?title=Inbox")[1]["items"]])
        self.assertEqual([], self.request("GET", "/api/tasks?title=inbox")[1]["items"])
        self.assertEqual([4], [item["id"] for item in self.request("GET", "/api/tasks?title=Caf%C3%A9")[1]["items"]])
        self.assertEqual([5], [item["id"] for item in self.request("GET", "/api/tasks?title=Cafe%CC%81")[1]["items"]])
        expected_pages = [([1, 2], True, 5), ([3, 4], True, 5), ([5], False, 5)]
        actual = []
        for offset in (0, 2, 4):
            _, body, _ = self.request("GET", f"/api/tasks?offset={offset}")
            actual.append(([item["id"] for item in body["items"]], body["partial"], body["total"]))
        self.assertEqual(expected_pages, actual)
        self.assertEqual(5, len(self.rows()))

    def test_editor_create_update_and_duplicate_titles_are_durable(self):
        self.start()
        status, created, correlation = self.request("POST", "/api/tasks", role="editor", body={"title": "  New task\t"})
        self.assertEqual(201, status)
        self.assertTrue(correlation)
        self.assertEqual((6, "New task", "open"), (created["id"], created["title"], created["status"]))
        self.assertEqual(created["created_at"], created["updated_at"])
        self.assertRegex(created["created_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
        before = created["updated_at"]
        status, updated, _ = self.request("PATCH", "/api/tasks/6", role="editor", body={"status": "in_progress"})
        self.assertEqual(200, status)
        self.assertEqual("in_progress", updated["status"])
        self.assertGreater(updated["updated_at"], before)
        self.assertRegex(updated["updated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
        self.assertEqual(2, len([row for row in self.rows() if row[1] == "Inbox"]))
        self.stop()
        self.start()
        self.assertEqual("in_progress", self.request("GET", "/api/tasks?status=in_progress")[1]["items"][-1]["status"])

    def test_role_validation_invalid_input_and_rejection_leave_rows_unchanged(self):
        self.start()
        original = self.rows()
        self.assertEqual(401, self.request("GET", "/api/tasks", role=None)[0])
        self.assertEqual(401, self.request("GET", "/api/tasks", role="unknown")[0])
        self.assertEqual(403, self.request("POST", "/api/tasks", role="viewer", body={"title": "No"})[0])
        for title in (" \t\r\n", "x" * 121, "a\x01", "a\u0080", "\ud800"):
            self.assertEqual(400, self.request("POST", "/api/tasks", role="editor", body={"title": title})[0])
        self.assertEqual(400, self.request("PATCH", "/api/tasks/1", role="editor", body={"status": "unknown"})[0])
        self.assertEqual(404, self.request("PATCH", "/api/tasks/99", role="editor", body={"status": "done"})[0])
        self.assertEqual(400, self.request("GET", "/api/tasks?offset=6")[0])
        self.assertEqual(400, self.request("GET", "/api/tasks?title=%C2%80")[0])
        self.assertEqual(original, self.rows())

    def test_retry_fault_fails_exactly_one_list_request(self):
        self.start(fail_one_list=True)
        self.assertEqual(503, self.request("GET", "/api/tasks")[0])
        status, body, _ = self.request("GET", "/api/tasks")
        self.assertEqual(200, status)
        self.assertEqual(5, body["total"])
        self.assertEqual(200, self.request("GET", "/api/tasks")[0])

    def test_unavailable_mode_never_creates_or_replaces_database(self):
        self.start()
        original = self.rows()
        self.stop()
        digest = hashlib.sha256(self.database.read_bytes()).hexdigest()
        self.start(database_unavailable=True)
        self.assertEqual(503, self.request("GET", "/api/tasks")[0])
        self.assertTrue(self.database.exists())
        self.assertEqual(digest, hashlib.sha256(self.database.read_bytes()).hexdigest())
        self.assertEqual(original, self.rows())
        self.stop()
        self.database.unlink()
        self.start(database_unavailable=True)
        self.assertEqual(503, self.request("GET", "/api/tasks")[0])
        self.assertFalse(self.database.exists())


def _manifest_sha(names):
    entries = [{"path": name, "sha256": hashlib.sha256((FIXTURE / name).read_bytes()).hexdigest()}
               for name in names]
    entries.sort(key=lambda row: row["path"].encode("utf-8"))
    raw = json.dumps(entries, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()


def _fixture_sha():
    body = {"scenario_version": 1,
            "schema_sha256": hashlib.sha256((FIXTURE / "schema.sql").read_bytes()).hexdigest(),
            "seed_sha256": hashlib.sha256((FIXTURE / "seed.json").read_bytes()).hexdigest()}
    return hashlib.sha256(json.dumps(body, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


if __name__ == "__main__":
    unittest.main()
