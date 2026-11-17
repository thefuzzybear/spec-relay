"""Local disposable task dashboard for app walkthroughs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
import argparse
import hashlib
import json
import sqlite3
import threading
import uuid


ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
STATUSES = {"open", "in_progress", "done"}
PAGE_SIZE = 2
MAX_BODY_BYTES = 8192


def raw_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest_sha(paths: tuple[str, ...]) -> str:
    rows = [{"path": name, "sha256": raw_sha(ROOT / name)} for name in paths]
    rows.sort(key=lambda item: item["path"].encode("utf-8"))
    encoded = json.dumps(rows, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_info() -> dict[str, str]:
    schema_sha = raw_sha(ROOT / "schema.sql")
    seed_sha = raw_sha(ROOT / "seed.json")
    fixture_bytes = json.dumps({
        "scenario_version": 1, "schema_sha256": schema_sha, "seed_sha256": seed_sha,
    }, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return {
        "frontend_build_id": manifest_sha(("static/index.html", "static/app.js", "static/style.css")),
        "backend_build_id": manifest_sha(("server.py", "schema.sql")),
        "fixture_build_id": hashlib.sha256(fixture_bytes).hexdigest(),
    }


def timestamp_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def valid_text(value: str) -> bool:
    return all(not (ord(char) <= 0x1F or 0x7F <= ord(char) <= 0x9F or 0xD800 <= ord(char) <= 0xDFFF)
               for char in value)


def normalize_title(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("Title must be text.")
    title = value.strip(" \t\r\n")
    if not 1 <= len(title) <= 120 or not valid_text(title):
        raise ValueError("Title must contain 1 to 120 allowed Unicode code points.")
    return title


def initialize_database(database_path: Path) -> None:
    database_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(database_path) as connection:
        connection.executescript((ROOT / "schema.sql").read_text(encoding="utf-8"))
        count = connection.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        if count == 0:
            seed = json.loads((ROOT / "seed.json").read_text(encoding="utf-8"))
            connection.executemany(
                "INSERT INTO tasks(id,title,status,created_at,updated_at) VALUES(?,?,?,?,?)",
                [(row["id"], row["title"], row["status"], row["created_at"], row["updated_at"])
                 for row in seed],
            )


def row_value(row: sqlite3.Row) -> dict:
    return {"id": row["id"], "title": row["title"], "status": row["status"],
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler, *, database_path: Path, fail_one_list=False,
                 database_unavailable=False):
        self.database_path = database_path.resolve()
        self.database_unavailable = bool(database_unavailable)
        self._fault_lock = threading.Lock()
        self._fail_one_list = bool(fail_one_list)
        if not self.database_unavailable:
            initialize_database(self.database_path)
        super().__init__(address, handler)

    def fail_next_list(self) -> bool:
        with self._fault_lock:
            if self._fail_one_list:
                self._fail_one_list = False
                return True
            return False


class Handler(BaseHTTPRequestHandler):
    server: DashboardServer

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/build-info":
            return self.send_json(200, build_info())
        if parsed.path == "/api/tasks":
            return self.list_tasks(parse_qs(parsed.query, keep_blank_values=True))
        if parsed.path == "/":
            return self.send_file("index.html", "text/html; charset=utf-8")
        if parsed.path in {"/app.js", "/style.css"}:
            filename = parsed.path.lstrip("/")
            mime = "text/javascript; charset=utf-8" if filename.endswith(".js") else "text/css; charset=utf-8"
            return self.send_file(filename, mime)
        self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        if urlparse(self.path).path != "/api/tasks":
            return self.send_json(404, {"error": "not_found"})
        role = self.require_role(write=True)
        if role is None:
            return
        body = self.read_body()
        if body is None:
            return
        try:
            payload = json.loads(body)
            if set(payload) != {"title"}:
                raise ValueError("Request fields are invalid.")
            title = normalize_title(payload["title"])
        except (ValueError, TypeError, json.JSONDecodeError):
            return self.send_json(400, {"error": "invalid_title"})
        if self.server.database_unavailable:
            return self.send_json(503, {"error": "database_unavailable"})
        now = timestamp_now()
        with sqlite3.connect(self.server.database_path) as connection:
            connection.row_factory = sqlite3.Row
            cursor = connection.execute(
                "INSERT INTO tasks(title,status,created_at,updated_at) VALUES(?,?,?,?)",
                (title, "open", now, now),
            )
            task_id = cursor.lastrowid
            row = connection.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        return self.send_json(201, self.row_dict(row))

    def do_PATCH(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        if len(parts) != 3 or parts[:2] != ["api", "tasks"]:
            return self.send_json(404, {"error": "not_found"})
        role = self.require_role(write=True)
        if role is None:
            return
        try:
            task_id = int(parts[2])
            if task_id < 1:
                raise ValueError
        except ValueError:
            return self.send_json(400, {"error": "invalid_id"})
        body = self.read_body()
        if body is None:
            return
        try:
            payload = json.loads(body)
            status = payload["status"]
            if set(payload) != {"status"} or status not in STATUSES:
                raise ValueError("Status is invalid.")
        except (ValueError, TypeError, json.JSONDecodeError, KeyError):
            return self.send_json(400, {"error": "invalid_status"})
        if self.server.database_unavailable:
            return self.send_json(503, {"error": "database_unavailable"})
        with sqlite3.connect(self.server.database_path) as connection:
            connection.row_factory = sqlite3.Row
            previous = connection.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if previous is None:
                return self.send_json(404, {"error": "task_not_found"})
            prior = datetime.fromisoformat(previous["updated_at"].replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            updated = max(now, prior + timedelta(microseconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            connection.execute("UPDATE tasks SET status=?,updated_at=? WHERE id=?", (status, updated, task_id))
            row = connection.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        return self.send_json(200, self.row_dict(row))

    def list_tasks(self, query):
        role = self.require_role()
        if role is None:
            return
        if self.server.fail_next_list():
            return self.send_json(503, {"error": "temporary_unavailable", "retryable": True})
        if self.server.database_unavailable:
            return self.send_json(503, {"error": "database_unavailable"})
        if not set(query).issubset({"status", "title", "offset"}):
            return self.send_json(400, {"error": "invalid_filter"})
        if any(len(query.get(key, [])) > 1 for key in ("status", "title", "offset")):
            return self.send_json(400, {"error": "invalid_filter"})
        status = query.get("status", [""])[0]
        title_filter = query.get("title", [""])[0]
        raw_offset = query.get("offset", ["0"])[0]
        if status and status not in STATUSES:
            return self.send_json(400, {"error": "invalid_status_filter"})
        if not valid_text(title_filter):
            return self.send_json(400, {"error": "invalid_title_filter"})
        try:
            offset = int(raw_offset)
        except ValueError:
            return self.send_json(400, {"error": "invalid_offset"})
        if raw_offset != str(offset) or offset not in {0, 2, 4}:
            return self.send_json(400, {"error": "invalid_offset"})
        with sqlite3.connect(self.server.database_path) as connection:
            connection.row_factory = sqlite3.Row
            rows = [row_value(row) for row in connection.execute("SELECT * FROM tasks ORDER BY id")]
        filtered = [row for row in rows
                    if (not status or row["status"] == status)
                    and (not title_filter or title_filter in row["title"])]
        page = filtered[offset:offset + PAGE_SIZE]
        total = len(filtered)
        return self.send_json(200, {
            "items": page, "offset": offset, "page_size": PAGE_SIZE, "total": total,
            "partial": offset + len(page) < total, "correlation_id": self.correlation_id,
        })

    def require_role(self, write=False):
        role = self.headers.get("X-Fixture-Role")
        if role not in {"editor", "viewer"}:
            self.send_json(401, {"error": "invalid_role"})
            return None
        if write and role != "editor":
            self.send_json(403, {"error": "write_forbidden"})
            return None
        return role

    def read_body(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 0 or size > MAX_BODY_BYTES:
                raise ValueError
            return self.rfile.read(size)
        except ValueError:
            self.send_json(400, {"error": "invalid_body_size"})
            return None

    def send_file(self, name, content_type):
        target = STATIC / name
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(target.stat().st_size))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Correlation-ID", self.correlation_id)
        self.end_headers()
        self.wfile.write(target.read_bytes())

    def send_json(self, status, value):
        value = dict(value)
        value.setdefault("correlation_id", self.correlation_id)
        encoded = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("X-Correlation-ID", self.correlation_id)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    @property
    def correlation_id(self):
        return self._correlation_id

    def handle_one_request(self):
        self._correlation_id = str(uuid.uuid4())
        return super().handle_one_request()

    @staticmethod
    def row_dict(row):
        return {"id": row["id"], "title": row["title"], "status": row["status"],
                "created_at": row["created_at"], "updated_at": row["updated_at"]}

    def log_message(self, format_string, *args):
        return


def create_server(host: str, port: int, *, database_path: Path,
                  fail_one_list=False, database_unavailable=False) -> DashboardServer:
    return DashboardServer((host, port), Handler, database_path=database_path,
                           fail_one_list=fail_one_list,
                           database_unavailable=database_unavailable)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--fail-one-list", action="store_true")
    parser.add_argument("--database-unavailable", action="store_true")
    args = parser.parse_args(argv)
    server = create_server(args.host, args.port, database_path=args.database,
                           fail_one_list=args.fail_one_list,
                           database_unavailable=args.database_unavailable)
    print(json.dumps({"host": args.host, "port": server.server_address[1], **build_info()}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
