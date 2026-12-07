"""Boundary tests for the workflow-v2 local code index."""

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from types import SimpleNamespace
import sys
import time
import unittest
from unittest.mock import patch

from test_workflow_v2_code_context import CodeContextCase, PARSER_CACHE, REPO
from ub_execute.tools import call as call_tool
from ub_execute.runtime import Runtime
from ub_execute.store import WorkflowError as ToolWorkflowError
from ub_execute.workflow_v2 import WorkflowError
from ub_execute.workflow_v2.code_context import code_index, get_code_chunk, search_code


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def profile_fixture():
    return SimpleNamespace(sha256=digest("test-only profile"), dimension=768, max_batch=8,
        max_query_tokens=512, timeout_ms=1200, document_prefix="title: none | text: ",
        code_query_prefix="task: code retrieval | query: ", max_document_chars=12000,
        max_result_count=8, max_candidate_records=32, max_result_chars=6000, max_query_chars=4096)


class FakeEmbedder:
    def __init__(self, profile=None):
        self.profile = profile or profile_fixture()
        self.calls = []

    def embed_batch(self, texts, *, prefix, max_tokens, timeout_ms, cancellation):
        self.calls.append((tuple(texts), prefix, timeout_ms))
        vector = [0.0] * self.profile.dimension
        vector[0] = 1.0
        return tuple(tuple(vector) for _ in texts)


class DeadlineEmbedder(FakeEmbedder):
    def embed_batch(self, texts, *, prefix, max_tokens, timeout_ms, cancellation):
        self.calls.append((tuple(texts), prefix, timeout_ms))
        end = time.monotonic() + min(0.65, timeout_ms / 1000)
        while time.monotonic() < end:
            if cancellation():
                raise TimeoutError("fixture deadline")
            time.sleep(0.01)
        vector = [0.0] * self.profile.dimension
        vector[0] = 1.0
        return tuple(tuple(vector) for _ in texts)


class CodeContextEdgeTests(CodeContextCase):
    def test_bounded_tracked_inventory_does_not_select_every_source(self):
        from ub_execute.workflow_v2 import code_context
        names = [f'src/file_{number}.ts' for number in range(4100)]
        payload = ('\0'.join(names) + '\0').encode()
        with patch.object(code_context.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=payload)):
            inventory = code_context._tracked_inventory(self.root)
            self.assertEqual(len(inventory), 4100)
            self.assertIn(names[0], inventory)
            with self.assertRaisesRegex(WorkflowError, 'Selected source files'):
                code_context._tracked_paths(self.root, None)
            tracked, selected = code_context._tracked_paths(self.root, [names[0]])
            self.assertEqual(tracked, inventory)
            self.assertEqual(selected, [names[0]])

    def test_duplicate_embedding_input_links_every_chunk_on_cold_and_warm_build(self):
        source = "def repeated():\n    return 'same body'\n\ndef repeated():\n    return 'same body'\n"
        self.write_source("src/repeated.py", source)
        self.commit_sources()
        client = FakeEmbedder()
        from ub_execute.workflow_v2 import code_context
        with patch.object(code_context, "_profile", return_value=(client.profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client", return_value=(client.profile, client)):
            cold = code_index(str(self.root), str(self.state), paths=["src/repeated.py"], embedding_client=client)
            connection = sqlite3.connect(self.state / "code-context.sqlite3")
            cold_rows = connection.execute(
                "SELECT chunk_id,cache_key FROM chunk_embedding WHERE generation_sha256=? ORDER BY chunk_id",
                (cold["generation_sha256"],)).fetchall()
            cache_count = connection.execute("SELECT COUNT(*) FROM embedding_cache").fetchone()[0]
            connection.close()

            warm = code_index(str(self.root), str(self.state), paths=["src/repeated.py"], embedding_client=client)
            connection = sqlite3.connect(self.state / "code-context.sqlite3")
            warm_rows = connection.execute(
                "SELECT chunk_id,cache_key FROM chunk_embedding WHERE generation_sha256=? ORDER BY chunk_id",
                (warm["generation_sha256"],)).fetchall()
            connection.close()

        self.assertEqual(cold["indexed_chunk_count"], 2)
        self.assertEqual(len({row[0] for row in cold_rows}), 2)
        self.assertEqual(len(cold_rows), 2)
        self.assertEqual(len({row[1] for row in cold_rows}), 1)
        self.assertEqual(cache_count, 1)
        self.assertEqual((cold["embedding_requests"], len(client.calls), len(client.calls[0][0])), (1, 1, 1))
        self.assertEqual(warm["generation_sha256"], cold["generation_sha256"])
        self.assertEqual(warm["embedding_requests"], 0)
        self.assertEqual(warm_rows, cold_rows)

    def test_generation_binds_complete_canonical_tracked_inventory(self):
        self.write_source("src/selected.py", "def selected():\n    return 1\n")
        self.write_source("docs/first.txt", "tracked one\n")
        self.commit_sources()
        first = self.build(["src/selected.py"])
        first_inventory = first["tracked_path_inventory_sha256"]

        (self.root / "docs/first.txt").unlink()
        subprocess.run(["git", "rm", "--cached", "-q", "--", "docs/first.txt"], cwd=self.root, check=True)
        self.write_source("docs/second.txt", "tracked two\n")
        self.commit_sources()
        second = self.build(["src/selected.py"])

        self.assertNotEqual(first_inventory, second["tracked_path_inventory_sha256"])
        self.assertNotEqual(first["generation_sha256"], second["generation_sha256"])
        self.assertEqual(first["selected_file_count"], second["selected_file_count"])
        self.assertEqual(first["tracked_file_count"], second["tracked_file_count"])

    def test_embedding_cache_reads_only_bounded_requested_keys(self):
        self.write_source("src/cache.py", "def cache_target():\n    return 'fixture'\n")
        self.commit_sources()
        client = FakeEmbedder()
        from ub_execute.workflow_v2 import code_context
        with patch.object(code_context, "_profile", return_value=(client.profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client", return_value=(client.profile, client)):
            first = code_index(str(self.root), str(self.state), paths=["src/cache.py"], embedding_client=client)
            database = self.state / "code-context.sqlite3"
            connection = sqlite3.connect(database)
            connection.execute("INSERT INTO embedding_cache VALUES(?,?,?,?,?)",
                ("historical-unrequested-key", "old-profile", "old-chunk", "old/path.py", "not-json"))
            connection.commit()
            connection.close()

            original = code_context._readonly_database
            statements = []

            class RecordingConnection:
                def __init__(self, wrapped):
                    self.wrapped = wrapped

                def execute(self, statement, parameters=()):
                    statements.append((statement, tuple(parameters)))
                    return self.wrapped.execute(statement, parameters)

                def close(self):
                    self.wrapped.close()

            def recording_database(path):
                return RecordingConnection(original(path))

            with patch.object(code_context, "_readonly_database", side_effect=recording_database):
                second = code_index(str(self.root), str(self.state), paths=["src/cache.py"], embedding_client=client)

        cache_reads = [(sql, params) for sql, params in statements if "FROM embedding_cache" in sql]
        self.assertTrue(cache_reads)
        self.assertTrue(all("WHERE cache_key IN" in sql for sql, _ in cache_reads))
        self.assertTrue(all(len(params) <= 256 for _, params in cache_reads))
        self.assertEqual(second["generation_sha256"], first["generation_sha256"])
        self.assertEqual(second["embedding_requests"], 0)

    def test_sqlite_query_failure_is_not_reported_as_complete_empty_search(self):
        self.write_source("src/search.py", "def searchable_target():\n    return 'known hit'\n")
        self.commit_sources()
        self.build(["src/search.py"])
        connection = sqlite3.connect(self.state / "code-context.sqlite3")
        connection.execute("DROP TABLE chunks_fts")
        connection.commit()
        connection.close()

        with self.assertRaises(WorkflowError):
            search_code(str(self.root), str(self.state), "unrelated lexical phrase")

    def test_search_historical_flag_tracks_generation_not_source_freshness(self):
        self.write_source("src/history.py", "def history_target():\n    return 'old source'\n")
        self.commit_sources()
        old = self.build(["src/history.py"])
        old_hit = search_code(str(self.root), str(self.state), "history_target", generation_sha256=old["generation_sha256"])
        self.assertFalse(old_hit["historical"])
        self.assertTrue(all(hit["historical"] is False for hit in old_hit["hits"]))

        self.write_source("src/history.py", "def history_target():\n    return 'new source'\n")
        self.commit_sources()
        active = self.build(["src/history.py"])
        active_result = search_code(str(self.root), str(self.state), "history_target",
                                    generation_sha256=active["generation_sha256"])
        self.assertFalse(active_result["historical"])
        self.assertTrue(all(hit["historical"] is False for hit in active_result["hits"]))

        historical = search_code(str(self.root), str(self.state), "history_target",
                                 generation_sha256=old["generation_sha256"])
        self.assertTrue(historical["historical"])
        self.assertTrue(all(hit["historical"] is True for hit in historical["hits"]))
        self.assertTrue(all(hit["freshness"] == "stale-for-deleted-or-edited-source"
                            for hit in historical["hits"]))

    def test_historical_reads_require_explicit_generation_at_all_entrypoints(self):
        self.write_source("src/history.py", "def history_target():\n    return 'indexed source'\n")
        self.commit_sources()
        built = self.build(["src/history.py"])
        chunk_id = search_code(str(self.root), str(self.state), "history_target")["hits"][0]["chunk_id"]
        (self.root / "src/history.py").write_text(
            "def history_target():\n    return 'edited source'\n", encoding="utf-8")

        with self.assertRaises(WorkflowError):
            get_code_chunk(str(self.root), str(self.state), None, chunk_id, historical=True)
        with self.assertRaises(ToolWorkflowError):
            call_tool(Runtime(str(self.root / ".state" / "historical-runtime.sqlite3")),
                "workflow_v2_get_code_chunk", {
                    "repository_root": str(self.root), "state_dir": str(self.state),
                    "generation_sha256": None, "chunk_id": chunk_id, "historical": True,
                })

        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                   PYTHONPATH=str(REPO / "src") + os.pathsep + str(REPO / "tests"))
        common = [sys.executable, "-m", "ub_execute.workflow_v2", "get-code-chunk",
                  "--repo-root", str(self.root), "--state-dir", str(self.state),
                  "--chunk-id", chunk_id, "--historical"]
        rejected = subprocess.run(common, cwd=REPO, env=env, capture_output=True, check=False)
        self.assertEqual(rejected.returncode, 2, rejected.stdout.decode())

        api_result = get_code_chunk(str(self.root), str(self.state), built["generation_sha256"],
                                    chunk_id, historical=True)
        self.assertTrue(api_result["historical"])
        self.assertEqual(api_result["freshness"], "stale-for-deleted-or-edited-source")
        mcp_result = call_tool(Runtime(str(self.root / ".state" / "historical-runtime.sqlite3")),
            "workflow_v2_get_code_chunk", {
                "repository_root": str(self.root), "state_dir": str(self.state),
                "generation_sha256": built["generation_sha256"], "chunk_id": chunk_id,
                "historical": True,
            })
        self.assertTrue(mcp_result["historical"])
        self.assertEqual(mcp_result["freshness"], "stale-for-deleted-or-edited-source")
        accepted = subprocess.run(common + ["--generation-sha256", built["generation_sha256"]],
                                  cwd=REPO, env=env, capture_output=True, check=False)
        self.assertEqual(accepted.returncode, 0, accepted.stderr.decode())
        cli_result = json.loads(accepted.stdout)
        self.assertTrue(cli_result["historical"])
        self.assertEqual(cli_result["freshness"], "stale-for-deleted-or-edited-source")

    def test_search_profile_deadline_includes_lexical_freshness(self):
        from ub_execute.workflow_v2 import code_context

        profile = SimpleNamespace(**vars(profile_fixture()))
        profile.timeout_ms = 1000
        client = FakeEmbedder(profile)
        self.write_source("src/tasks.py",
            "def task_alpha():\n    return 'pending work item'\n\n"
            "def task_beta():\n    return 'pending work item'\n")
        self.commit_sources()
        with patch.object(code_context, "_profile", return_value=(profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client", return_value=(profile, client)):
            code_index(str(self.root), str(self.state), paths=["src/tasks.py"], embedding_client=client)
        client.calls.clear()

        class Clock:
            now = 10.0

            def monotonic(self):
                return self.now

            def advance(self, seconds):
                self.now += seconds

        clock = Clock()
        real_readonly_database = code_context._readonly_database
        real_freshness = code_context._freshness

        class TimedConnection:
            def __init__(self, connection, **kwargs):
                self.connection = connection

            def execute(self, *args, **kwargs):
                return self.connection.execute(*args, **kwargs)

            def close(self):
                return self.connection.close()

            def __getattr__(self, name):
                return getattr(self.connection, name)

        def timed_freshness(*args, **kwargs):
            result = real_freshness(*args, **kwargs)
            clock.advance(1.1)
            return result

        with patch.object(code_context.time, "monotonic", clock.monotonic), \
                patch.object(code_context, "_readonly_database",
                             side_effect=lambda path, **kwargs: TimedConnection(
                                 real_readonly_database(path, **kwargs), **kwargs)), \
                patch.object(code_context, "_freshness", side_effect=timed_freshness), \
                patch.object(code_context, "_profile", return_value=(profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client", return_value=(profile, None)):
            with self.assertRaisesRegex(WorkflowError, "(?i)timeout|timed out"):
                search_code(str(self.root), str(self.state), "task_alpha")
        self.assertEqual(client.calls, [])

    def test_search_deadline_covers_generation_metadata_and_lexical_sql(self):
        from ub_execute.workflow_v2 import code_context

        profile = SimpleNamespace(**vars(profile_fixture()))
        profile.timeout_ms = 1000
        self.write_source("src/lexical.py", "def lexical_target():\n    return 'pending work item'\n")
        self.commit_sources()
        with patch.object(code_context, "_profile", return_value=(profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client", return_value=(profile, None)):
            code_index(str(self.root), str(self.state), paths=["src/lexical.py"])

        class Clock:
            now = 30.0

            def monotonic(self):
                return self.now

            def advance(self):
                self.now += 1.1

        clock = Clock()
        real_readonly_database = code_context._readonly_database

        class TimedConnection:
            def __init__(self, connection):
                self.connection = connection

            def execute(self, statement, *args, **kwargs):
                if phase[0] == "metadata" and "metadata_json" in statement:
                    clock.advance()
                if phase[0] == "lexical" and "chunks_fts MATCH" in statement:
                    clock.advance()
                return self.connection.execute(statement, *args, **kwargs)

            def close(self):
                self.connection.close()

            def __getattr__(self, name):
                return getattr(self.connection, name)

        phase = [None]
        with patch.object(code_context.time, "monotonic", clock.monotonic), \
                patch.object(code_context, "_readonly_database", side_effect=lambda path, **kwargs:
                             TimedConnection(real_readonly_database(path, **kwargs))), \
                patch.object(code_context, "_profile", return_value=(profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client", return_value=(profile, None)):
            for selected_phase in ("metadata", "lexical"):
                with self.subTest(phase=selected_phase):
                    phase[0] = selected_phase
                    clock.now = 30.0
                    with self.assertRaisesRegex(WorkflowError, "(?i)timeout|timed out"):
                        search_code(str(self.root), str(self.state), "pending work item")

    def test_search_deadline_bounds_dense_scoring_and_embedding_cancellation(self):
        from ub_execute.workflow_v2 import code_context

        profile = SimpleNamespace(**vars(profile_fixture()))
        profile.timeout_ms = 1000
        self.write_source("src/tasks.py",
            "def task_alpha():\n    return 'pending work item'\n\n"
            "def task_beta():\n    return 'pending work item'\n")
        self.commit_sources()
        build_client = FakeEmbedder(profile)
        with patch.object(code_context, "_profile", return_value=(profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client", return_value=(profile, build_client)):
            code_index(str(self.root), str(self.state), paths=["src/tasks.py"], embedding_client=build_client)

        class Clock:
            now = 20.0

            def monotonic(self):
                self.now += 0.001
                return self.now

            def advance(self, seconds):
                self.now += seconds

        clock = Clock()
        real_valid_vector = code_context._valid_vector
        dense_calls = [0]

        class SearchEmbedder(FakeEmbedder):
            def __init__(self, phase):
                super().__init__(profile)
                self.phase = phase
                self.cancelled = False

            def embed_batch(self, texts, *, prefix, max_tokens, timeout_ms, cancellation):
                self.calls.append((tuple(texts), prefix, timeout_ms))
                self.asserted_cancellation = callable(cancellation)
                if self.phase == "embedding":
                    clock.advance(1.1)
                    self.cancelled = cancellation()
                    if self.cancelled:
                        raise TimeoutError("fixture deadline")
                vector = [0.0] * profile.dimension
                vector[0] = 1.0
                return tuple(tuple(vector) for _ in texts)

        def timed_valid_vector(*args, **kwargs):
            result = real_valid_vector(*args, **kwargs)
            dense_calls[0] += 1
            if dense_calls[0] > 1:
                clock.advance(1.1)
            return result

        with patch.object(code_context.time, "monotonic", clock.monotonic), \
                patch.object(code_context, "_valid_vector", side_effect=timed_valid_vector), \
                patch.object(code_context, "_profile", return_value=(profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client",
                             side_effect=lambda current, configured, injected: (current, injected)):
            for phase in ("embedding", "dense"):
                with self.subTest(phase=phase):
                    clock.now = 20.0
                    dense_calls[0] = 0
                    search_client = SearchEmbedder(phase)
                    with self.assertRaisesRegex(WorkflowError, "(?i)timeout|timed out"):
                        search_code(str(self.root), str(self.state), "find pending work item",
                                    embedding_client=search_client)
                    self.assertTrue(search_client.calls)
                    self.assertLess(search_client.calls[-1][2], profile.timeout_ms)
                    self.assertTrue(search_client.asserted_cancellation)
                    if phase == "embedding":
                        self.assertTrue(search_client.cancelled)

    def test_paths_skip_sensitive_generated_symlink_and_unknown_language(self):
        self.write_source("src/app.py", "def app():\n    return True\n")
        self.write_source(".env", "TOKEN=fixture\n")
        self.write_source("build/out.py", "def generated():\n    return True\n")
        self.write_source("src/demo.cob", "PROGRAM-ID. DEMO.\n")
        link = self.root / "src/link.py"
        link.symlink_to(self.root / "src/app.py")
        subprocess.run(["git", "add", "--", "src/link.py"], cwd=self.root, check=True)
        self.commit_sources()
        build = self.build(["src/app.py", ".env", "build/out.py", "src/demo.cob", "src/link.py"])
        states = {item["path"]: item["parser_state"] for item in build["files"]}
        self.assertEqual(states["src/app.py"], "parsed")
        self.assertEqual(states[".env"], "skip-sensitive-path")
        self.assertEqual(states["build/out.py"], "skip-generated-path")
        self.assertEqual(states["src/demo.cob"], "unsupported-language")
        self.assertEqual(states["src/link.py"], "skip-symlink")
        with self.assertRaises(WorkflowError):
            code_index(str(self.root), str(self.state), paths=["../outside.py"])

    def test_parser_errors_and_missing_grammar_are_explicit_without_download(self):
        self.write_source("src/broken.py", "def broken(:\n")
        self.write_source("src/value.ts", "export const value = 1;\n")
        self.commit_sources()
        no_grammar = self.root / "empty-parser-cache"
        result = code_index(str(self.root), str(self.state), parser_cache_dir=str(no_grammar),
                            paths=["src/broken.py", "src/value.ts"])
        states = {item["path"]: item["parser_state"] for item in result["files"]}
        self.assertEqual(states["src/broken.py"], "malformed-source")
        self.assertEqual(states["src/value.ts"], "parser-unavailable")
        self.assertEqual(result["parser_states"]["typescript"], "parser-unavailable")
        self.assertEqual(result["indexed_chunk_count"], 0)

    def test_oversize_functions_split_at_statement_boundaries_and_report_unsplittable_nodes(self):
        source = "def grouped():\n" + "".join(f"    value_{i} = {i}\n" for i in range(60))
        source += "\ndef too_large():\n    payload = '" + ("x" * 400) + "'\n"
        self.write_source("src/grouped.py", source)
        self.commit_sources()
        build = code_index(str(self.root), str(self.state), paths=["src/grouped.py"],
                           limits={"max_chunk_bytes": 256})
        self.assertGreater(build["indexed_chunk_count"], 1)
        self.assertTrue(any(item["symbol"] == "grouped" for item in build["unsupported_chunks"]) is False)
        self.assertTrue(any(item["symbol"] == "too_large" for item in build["unsupported_chunks"]))
        result = search_code(str(self.root), str(self.state), "grouped")
        self.assertTrue(result["hits"])
        self.assertTrue(all(len(hit["text"].encode()) <= 256 for hit in result["hits"]))

    def test_python_decorator_span_includes_at_marker_and_utf8_offsets(self):
        source = "# café\n@cache\ndef decorated():\n    return 1\n"
        self.write_source("src/decorated.py", source)
        self.commit_sources()
        self.build(["src/decorated.py"])
        hit = search_code(str(self.root), str(self.state), "decorated")["hits"][0]
        self.assertEqual(hit["start_byte"], len("# café\n".encode("utf-8")))
        self.assertEqual(hit["end_byte"], len(source.encode("utf-8")) - 1)
        self.assertTrue(hit["text"].startswith("@cache"))

    def test_embedding_cache_is_profile_and_context_bound_and_exact_search_skips_query_embedding(self):
        self.write_source("src/task.py", "def alpha_task():\n    return 'unfinished work item'\n\ndef beta_task():\n    return 'pending work item'\n")
        self.commit_sources()
        client = FakeEmbedder()
        profile = client.profile
        from ub_execute.workflow_v2 import code_context
        profile_patch = patch.object(code_context, "_profile", return_value=(profile, None, "profile_configured"))
        client_patch = patch.object(code_context, "_with_injected_client",
                                    side_effect=lambda current, configured, injected: (current, injected))
        with profile_patch, client_patch:
            first = code_index(str(self.root), str(self.state), parser_cache_dir=str(PARSER_CACHE),
                               paths=["src/task.py"], embedding_client=client)
            self.assertEqual(first["semantic_state"], "unqualified")
            self.assertEqual(first["embedding_requests"], 1)
            embedded_text = client.calls[0][0][0]
            self.assertIn("File: src/task.py", embedded_text)
            self.assertIn("Symbol: alpha_task", embedded_text)
            self.assertEqual(len(client.calls), 1)

            unchanged = code_index(str(self.root), str(self.state), parser_cache_dir=str(PARSER_CACHE),
                                   paths=["src/task.py"], embedding_client=client)
            self.assertEqual(unchanged["generation_sha256"], first["generation_sha256"])
            self.assertEqual(unchanged["embedding_requests"], 0)
            self.assertEqual(len(client.calls), 1)

            exact = search_code(str(self.root), str(self.state), "alpha_task", embedding_client=client)
            self.assertEqual(exact["semantic_reason"], "exact_symbol_fast_path")
            self.assertFalse(exact["dense_used"])
            self.assertEqual(len(client.calls), 1)
            semantic = search_code(str(self.root), str(self.state), "find unfinished work item", embedding_client=client)
            self.assertEqual(semantic["semantic_state"], "unqualified")
            self.assertTrue(semantic["dense_used"])
            self.assertEqual(len(client.calls), 2)

    def test_profile_mismatch_and_bound_sql_query_cannot_change_index(self):
        self.write_source("src/task.py", "def safe_lookup():\n    return 'status Inbox'\n")
        self.commit_sources()
        code_index(str(self.root), str(self.state), paths=["src/task.py"])
        client = FakeEmbedder()
        from ub_execute.workflow_v2 import code_context
        with patch.object(code_context, "_profile", return_value=(client.profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client", return_value=(client.profile, client)):
            with self.assertRaises(WorkflowError):
                search_code(str(self.root), str(self.state), "safe_lookup", embedding_client=client)
        result = search_code(str(self.root), str(self.state), "\" OR 1=1; DROP TABLE chunks;--")
        self.assertEqual(result["semantic_state"], "unavailable")
        self.assertIsNotNone(get_code_chunk(str(self.root), str(self.state), result["generation_sha256"],
            search_code(str(self.root), str(self.state), "safe_lookup")["hits"][0]["chunk_id"]))

    def test_global_embedding_deadline_keeps_lexical_index_without_partial_vectors(self):
        source = "\n".join(f"def task_{i}():\n    return {i}" for i in range(9)) + "\n"
        self.write_source("src/tasks.py", source)
        self.commit_sources()
        client = DeadlineEmbedder()
        from ub_execute.workflow_v2 import code_context
        with patch.object(code_context, "_profile", return_value=(client.profile, None, "profile_configured")), \
                patch.object(code_context, "_with_injected_client", return_value=(client.profile, client)):
            with self.assertRaises(WorkflowError):
                code_index(str(self.root), str(self.state), paths=["src/tasks.py"],
                           limits={"timeout_seconds": 1}, embedding_client=client)
        self.assertFalse((self.state / "code-context.sqlite3").exists())
        self.assertLessEqual(len(client.calls), 2)

    def test_source_change_before_publish_aborts_without_database(self):
        source_path = self.root / "src" / "race.py"
        self.write_source("src/race.py", "def stable():\n    return 1\n")
        self.commit_sources()
        from ub_execute.workflow_v2 import code_context
        original = code_context._python_chunks

        def mutate_after_parse(*args, **kwargs):
            result = original(*args, **kwargs)
            source_path.write_text("def changed():\n    return 2\n", encoding="utf-8")
            return result

        with patch("ub_execute.workflow_v2.code_context._python_chunks", side_effect=mutate_after_parse):
            with self.assertRaises(WorkflowError):
                self.build(["src/race.py"])
        self.assertFalse((self.state / "code-context.sqlite3").exists())

    def test_mcp_index_search_and_chunk_tools_execute_full_read_path(self):
        self.write_source("src/repair.py", "def build_repair_packet():\n    return 'original owner packet'\n")
        self.commit_sources()
        runtime = Runtime(str(self.root / ".state" / "mcp-runtime.sqlite3"))
        indexed = call_tool(runtime, "workflow_v2_code_index", {
            "repository_root": str(self.root), "state_dir": str(self.state),
            "paths": ["src/repair.py"], "parser_cache_dir": str(PARSER_CACHE),
        })
        self.assertEqual(indexed["indexed_chunk_count"], 1)
        search = call_tool(runtime, "workflow_v2_search_code", {
            "repository_root": str(self.root), "state_dir": str(self.state), "query": "build_repair_packet",
        })
        self.assertEqual(search["hits"][0]["symbol"], "build_repair_packet")
        chunk = call_tool(runtime, "workflow_v2_get_code_chunk", {
            "repository_root": str(self.root), "state_dir": str(self.state),
            "generation_sha256": indexed["generation_sha256"], "chunk_id": search["hits"][0]["chunk_id"],
        })
        self.assertEqual(chunk["text"], "def build_repair_packet():\n    return 'original owner packet'")
        with self.assertRaises(ToolWorkflowError):
            call_tool(runtime, "workflow_v2_search_code", {
                "repository_root": str(self.root), "state_dir": str(self.state), "query": "x",
                "unexpected": True,
            })

    def test_cli_runs_index_search_and_active_chunk_read(self):
        self.write_source("src/cli.py", "def cli_target():\n    return 'active chunk'\n")
        self.commit_sources()
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                   PYTHONPATH=str(REPO / "src") + os.pathsep + str(REPO / "tests"))
        common = [sys.executable, "-m", "ub_execute.workflow_v2"]
        indexed = subprocess.run(common + ["code-index", "--repo-root", str(self.root), "--state-dir", str(self.state),
            "--paths", "src/cli.py"], cwd=REPO, env=env, capture_output=True, check=False)
        self.assertEqual(indexed.returncode, 0, indexed.stderr.decode())
        build = json.loads(indexed.stdout)
        searched = subprocess.run(common + ["search-code", "--repo-root", str(self.root), "--state-dir", str(self.state),
            "--query", "cli_target"], cwd=REPO, env=env, capture_output=True, check=False)
        self.assertEqual(searched.returncode, 0, searched.stderr.decode())
        hit = json.loads(searched.stdout)["hits"][0]
        chunk = subprocess.run(common + ["get-code-chunk", "--repo-root", str(self.root), "--state-dir", str(self.state),
            "--chunk-id", hit["chunk_id"]], cwd=REPO, env=env, capture_output=True, check=False)
        self.assertEqual(chunk.returncode, 0, chunk.stderr.decode())
        self.assertEqual(json.loads(chunk.stdout)["generation_sha256"], build["generation_sha256"])

    def test_symlinked_state_or_database_is_rejected(self):
        self.write_source("src/app.py", "def app():\n    return 1\n")
        self.commit_sources()
        outside = Path(self.temp.name).parent / (Path(self.temp.name).name + "-outside")
        outside.mkdir()
        link = self.root / "linked-state"
        link.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(WorkflowError):
            code_index(str(self.root), str(link / "index"), paths=["src/app.py"])


if __name__ == "__main__":
    unittest.main()
