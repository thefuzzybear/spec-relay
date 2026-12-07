"""Regression cases for bounded embedding failures and framed source inputs."""
import hashlib
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.local_engine_authority import MODEL_ID
from ub_execute.context_bundle.rapid_mlx import UserManagedRapidMlxClient
from ub_execute.context_bundle.retrieval import RetrievalProfileV1
from ub_execute.workflow_v2 import code_context as cc


def profile():
    digest = hashlib.sha256(b"fixture").hexdigest()
    return RetrievalProfileV1("fixture", MODEL_ID, digest, digest, digest,
        "l2_unit_v1", 768, "doc: ", "code: ", "query: ", digest,
        max_document_chars=2000, timeout_ms=1000)


class EmbeddingFailureTests(unittest.TestCase):
    def test_permission_denied_has_safe_category(self):
        class DeniedConnection:
            def __init__(self, *args, **kwargs): pass
            def connect(self): raise PermissionError(1, "sensitive credential and path")
            def close(self): pass
        p = profile()
        client = UserManagedRapidMlxClient(p, api_key_path=None, wire_model_id="default")
        with patch("ub_execute.context_bundle.rapid_mlx.http.client.HTTPConnection", DeniedConnection):
            with self.assertRaises(AuthorityError) as raised:
                client.embed_batch(["sample"], prefix=p.document_prefix,
                    max_tokens=p.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        self.assertEqual(raised.exception.failure_category, "permission_denied")
        self.assertNotIn("sensitive", str(raised.exception))
        self.assertIsNone(raised.exception.__cause__)

    def test_index_preserves_failure_category(self):
        from ub_execute.context_bundle.errors import EmbeddingRequestError
        p = profile()
        class Client:
            def embed_batch(self, *args, **kwargs):
                raise EmbeddingRequestError("permission_denied")
        record = {"path": "a.py", "qualified_symbol": "a", "embedding_context": "", "text": "def a(): pass",
            "start_byte": 0, "end_byte": 13, "source_sha256": "a" * 64,
            "chunk_sha256": "b" * 64, "parser_version": "fixture", "chunking_policy_sha256": "c" * 64}
        with tempfile.TemporaryDirectory() as directory:
            result = cc._embed_chunks([record], Path(directory), p, Client(), time.monotonic() + 1)
        self.assertEqual(result[3:], ("unavailable", "permission_denied"))

    def test_framed_chunks_use_full_source_without_overflow(self):
        from test_workflow_v2_code_context import CodeContextCase
        case = CodeContextCase()
        case.setUp()
        self.addCleanup(case.tearDown)
        source = "class AdapterContractTests:\n" + "".join(
            f"    def test_case_{n}(self):\n        value = '{'x' * 110}'\n        return value\n" for n in range(18))
        case.write_source("tests/long_verifier.py", source)
        case.commit_sources()
        p = profile()
        seen = []
        class Client:
            profile = p
            def embed_batch(self, texts, **kwargs):
                seen.extend(texts)
                if any(len(text) > p.max_document_chars for text in texts):
                    raise AssertionError("Frame exceeds the profile input limit.")
                return tuple((1.0,) + (0.0,) * 767 for _ in texts)
        result = cc.code_index(str(case.root), str(case.state), paths=["tests/long_verifier.py"], embedding_client=Client())
        self.assertEqual(result["semantic_state"], "unqualified")
        self.assertTrue(seen)
        self.assertTrue(all(len(text) <= 2000 for text in seen))
        self.assertTrue(result["embedding_snapshot_sha256"])

    def test_http_failure_categories_do_not_include_response_text(self):
        p = profile()
        class Socket:
            def getpeername(self): return ("127.0.0.1", 18080)
        class Response:
            status = 401
            def read(self, maximum): return b"sensitive server failure text"
        class Connection:
            def __init__(self, *args, **kwargs): self.sock = Socket()
            def connect(self): pass
            def request(self, *args, **kwargs): pass
            def getresponse(self): return Response()
            def close(self): pass
        client = UserManagedRapidMlxClient(p, api_key_path=None, wire_model_id="default")
        with patch("ub_execute.context_bundle.rapid_mlx.http.client.HTTPConnection", Connection):
            for status, category in ((401, "auth_rejected"), (403, "auth_rejected"),
                (429, "rate_limited"), (503, "server_unavailable"), (400, "http_rejected"), (200, "invalid_response")):
                Response.status = status
                with self.subTest(status=status), self.assertRaises(AuthorityError) as raised:
                    client.embed_batch(["sample"], prefix=p.document_prefix,
                        max_tokens=p.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
                self.assertEqual(raised.exception.failure_category, category)
                self.assertNotIn("sensitive", str(raised.exception))
                self.assertIsNone(raised.exception.__cause__)

    def test_search_preserves_failure_and_never_claims_dense_success(self):
        from test_workflow_v2_code_context import CodeContextCase
        from ub_execute.context_bundle.errors import EmbeddingRequestError
        case = CodeContextCase()
        case.setUp()
        self.addCleanup(case.tearDown)
        case.write_source("src/item.py", "def item():\n    return 'pending work'\n")
        case.commit_sources()
        p = profile()
        class Client:
            profile = p
            def embed_batch(self, *args, **kwargs):
                raise EmbeddingRequestError("permission_denied")
        index = cc.code_index(str(case.root), str(case.state), paths=["src/item.py"],
            embedding_client=Client(), include_failure_category=True)
        self.assertEqual(index["semantic_reason"], "embedding_failed")
        self.assertEqual(index["embedding_failure_category"], "permission_denied")
        result = cc.search_code(str(case.root), str(case.state), "find pending work",
            embedding_client=Client(), include_failure_category=True)
        self.assertEqual(result["semantic_reason"], "profile_unconfigured")
        self.assertEqual(result["embedding_failure_category"], "permission_denied")
        self.assertFalse(result["dense_used"])
