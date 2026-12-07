"""Tests for complete embedding frame size limits."""
import tempfile
import time
import unittest
import hashlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_workflow_v2_code_context import CodeContextCase
from ub_execute.workflow_v2 import code_context as cc


def profile(prefix):
    return SimpleNamespace(sha256="d" * 64, document_prefix=prefix,
        max_document_chars=2000, dimension=768, max_batch=8,
        max_query_tokens=64, timeout_ms=1000)


class PrefixBudgetTests(unittest.TestCase):
    def test_overlimit_prefix_is_classified_before_client_call(self):
        p = profile("p" * 1951)
        record = {"path": "a.py", "qualified_symbol": "a", "embedding_context": "",
            "text": "def a(): pass", "start_byte": 0, "end_byte": 13,
            "source_sha256": "a" * 64, "chunk_sha256": "b" * 64,
            "parser_version": "fixture", "chunking_policy_sha256": "c" * 64}
        frame = cc._embedding_text(record)
        self.assertLessEqual(len(frame), p.max_document_chars)
        self.assertGreater(len(frame) + len(p.document_prefix), p.max_document_chars)
        class Client:
            def embed_batch(self, *args, **kwargs):
                raise AssertionError("Overlimit input reached the client.")
        with tempfile.TemporaryDirectory() as directory:
            result = cc._embed_chunks([record], Path(directory), p, Client(), time.monotonic() + 1)
        self.assertEqual(result[3:], ("unavailable", "input_limit"))

    def test_index_reserves_prefix_before_splitting_source_chunks(self):
        case = CodeContextCase()
        case.setUp()
        self.addCleanup(case.tearDown)
        source = "def item():\n" + "".join(f"    value_{n} = {n}\n" for n in range(12)) + "    return value_11\n"
        case.write_source("src/item.py", source)
        case.commit_sources()
        p = profile("p" * 1800)
        seen = []
        class Client:
            profile = p
            def embed_batch(self, texts, **kwargs):
                seen.extend(texts)
                if any(len(text) + len(p.document_prefix) > p.max_document_chars for text in texts):
                    raise AssertionError("Prefix plus frame exceeds the profile input limit.")
                return tuple((1.0,) + (0.0,) * 767 for _ in texts)
        with patch.object(cc, "_profile", return_value=(p, None, "profile_configured")):
            result = cc.code_index(str(case.root), str(case.state),
                paths=["src/item.py"], embedding_client=Client())
        self.assertEqual(result["semantic_state"], "unqualified")
        self.assertTrue(seen)
        self.assertTrue(all(len(text) + len(p.document_prefix) <= p.max_document_chars for text in seen))

if __name__ == "__main__":
    unittest.main()
