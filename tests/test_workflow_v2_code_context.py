"""Black-box acceptance cases for local workflow-v2 code context."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ub_execute.tools import catalog
from ub_execute.workflow_v2 import WorkflowError
from ub_execute.workflow_v2.code_context import code_index, get_code_chunk, search_code


REPO = Path(__file__).resolve().parents[1]
PARSER_CACHE = Path("/Users/fuzzybear/backkr-coding/ub-execute/.state/tree-sitter-v123")
BASE_CATALOG = Path(__file__).parent / "fixtures/workflow_v2_pre_ast_catalog.json"


class CodeContextCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / ".state" / "code-context"
        self.state.mkdir(parents=True)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.email", "code-context@example.invalid"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.name", "Code Context Test"], cwd=self.root, check=True)

    def tearDown(self):
        self.temp.cleanup()

    def write_source(self, path, value):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(value, encoding="utf-8")
        subprocess.run(["git", "add", "--", path], cwd=self.root, check=True)

    def commit_sources(self):
        subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                        "commit", "-qm", "source fixture"], cwd=self.root, check=True)

    def build(self, paths):
        return code_index(str(self.root), str(self.state), parser_cache_dir=str(PARSER_CACHE), paths=paths)


class WorkflowV2CodeContextTests(CodeContextCase):
    def test_T1_python_and_typescript_chunks_match_independent_source_spans(self):
        """T1: Index syntax chunks with exact source identity and spans."""
        python_source = "# café\ndef add(left, right):\n    return left + right\n"
        typescript_source = "export function add(left: number, right: number): number {\n  return left + right;\n}\n"
        self.write_source("src/task.py", python_source)
        self.write_source("src/math.ts", typescript_source)
        self.commit_sources()

        build = self.build(["src/task.py", "src/math.ts"])
        python_result = search_code(str(self.root), str(self.state), "add")
        python_hit = next(hit for hit in python_result["hits"] if hit["path"] == "src/task.py")
        self.assertEqual((python_hit["symbol"], python_hit["start_line"], python_hit["end_line"]), ("add", 2, 3))
        self.assertEqual((python_hit["start_byte"], python_hit["end_byte"]), (8, 53))
        self.assertEqual(python_hit["source_sha256"], hashlib.sha256(python_source.encode()).hexdigest())
        self.assertEqual(python_hit["relation_edges"], [])

        ts_result = search_code(str(self.root), str(self.state), "add")
        ts_hit = next(hit for hit in ts_result["hits"] if hit["path"] == "src/math.ts")
        self.assertEqual((ts_hit["symbol"], ts_hit["start_line"], ts_hit["end_line"]), ("add", 1, 3))
        self.assertEqual((ts_hit["start_byte"], ts_hit["end_byte"]), (0, 83))
        self.assertEqual(ts_hit["source_sha256"], hashlib.sha256(typescript_source.encode()).hexdigest())
        self.assertEqual(build["parser_states"]["typescript"], "cached-typescript-grammar")

        loop_source = "def pending_ids(rows):\n    return [row.id for row in rows if row.status == 'pending']\n"
        self.write_source("src/loop.py", loop_source)
        self.commit_sources()
        self.build(["src/loop.py"])
        loop_hit = search_code(str(self.root), str(self.state), "pending_ids")["hits"][0]
        self.assertEqual((loop_hit["symbol"], loop_hit["start_byte"], loop_hit["end_byte"]),
                         ("pending_ids", 0, len(loop_source.encode()) - 1))
        self.assertEqual(loop_hit["relation_edges"], [])

    def test_T2_immutable_generations_reuse_and_delete_old_source(self):
        """T2: Reuse unchanged chunks and preserve explicit historical generations."""
        self.write_source("src/keep.py", "def keep_item():\n    return 'keep'\n")
        self.write_source("src/gone.py", "def gone_item():\n    return 'gone'\n")
        self.commit_sources()
        first = self.build(["src/keep.py", "src/gone.py"])
        unchanged = self.build(["src/keep.py", "src/gone.py"])
        self.assertEqual(unchanged["generation_sha256"], first["generation_sha256"])
        self.assertTrue(unchanged["reused_chunks"])
        self.assertEqual(unchanged["embedding_requests"], 0)
        gone_id = search_code(str(self.root), str(self.state), "gone_item")["hits"][0]["chunk_id"]

        self.write_source("src/keep.py", "def keep_item():\n    return 'changed'\n")
        (self.root / "src/gone.py").unlink()
        subprocess.run(["git", "rm", "--cached", "-q", "--", "src/gone.py"], cwd=self.root, check=True)
        self.commit_sources()
        updated = self.build(["src/keep.py"])
        self.assertNotEqual(updated["generation_sha256"], first["generation_sha256"])
        old_chunk = get_code_chunk(str(self.root), str(self.state), first["generation_sha256"], gone_id,
                                   historical=True)
        self.assertEqual(old_chunk["freshness"], "stale-for-deleted-or-edited-source")
        self.assertTrue(old_chunk["historical"])
        self.assertFalse(any(hit["path"] == "src/gone.py"
                             for hit in search_code(str(self.root), str(self.state), "gone_item")["hits"]))

    def test_T3_query_budgets_and_stale_source_are_explicit(self):
        """T3: Search stays bounded and rejects chunks from a changed working copy."""
        self.write_source("src/task.py", "\n".join(
            f"def task_{number}():\n    return 'pending work item {number}'" for number in range(4)) + "\n")
        self.commit_sources()
        build = self.build(["src/task.py"])
        result = search_code(str(self.root), str(self.state), "pending work item", max_candidates=2,
                             max_result_chars=80)
        self.assertEqual(result["semantic_state"], "unavailable")
        self.assertTrue(result["truncated"])
        self.assertLessEqual(len(result["hits"]), 2)
        self.assertLessEqual(sum(len(hit["text"]) for hit in result["hits"]), 80)
        self.assertTrue(all(hit["freshness"] == "current" for hit in result["hits"]))

        self.write_source("src/task.py", "def changed_task():\n    return 'changed'\n")
        self.commit_sources()
        with self.assertRaises(WorkflowError):
            get_code_chunk(str(self.root), str(self.state), build["generation_sha256"],
                           result["hits"][0]["chunk_id"])

    def test_T4_additive_cli_mcp_and_worker_guidance_keep_frozen_catalog(self):
        """T4: Add code-context operations without changing the original catalog."""
        self.write_source("src/example.py", "def example():\n    return 'context'\n")
        self.commit_sources()
        build = self.build(["src/example.py"])

        original = json.loads(BASE_CATALOG.read_text(encoding="utf-8"))
        current = catalog()
        self.assertEqual(current[:len(original)], original)
        additions = current[len(original):]
        self.assertEqual([item["name"] for item in additions[:3]], [
            "workflow_v2_code_index", "workflow_v2_search_code", "workflow_v2_get_code_chunk",
        ])
        for item in additions:
            self.assertFalse(item["inputSchema"]["additionalProperties"])
            self.assertTrue(item["inputSchema"]["required"])

        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                   PYTHONPATH=str(REPO / "src") + os.pathsep + str(REPO / "tests"))
        help_result = subprocess.run([sys.executable, "-m", "ub_execute.workflow_v2", "--help"], cwd=REPO,
                                     env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(help_result.returncode, 0, help_result.stderr.decode())
        for operation in (b"code-index", b"search-code", b"get-code-chunk"):
            self.assertIn(operation, help_result.stdout)
        self.assertTrue(build["generation_sha256"])


if __name__ == "__main__":
    unittest.main()
