"""Test bounded source receipts for syntax files the parser cannot classify."""
import hashlib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_workflow_v2_code_context import CodeContextCase, PARSER_CACHE
from ub_execute.workflow_v2 import WorkflowError, code_context


class ParserFallbackTests(CodeContextCase):
    def test_malformed_typescript_records_a_full_source_discovery_span(self):
        raw = b"export function broken( {\n  return 1;\n}\n"
        class Parser:
            def parse(self, source):
                return SimpleNamespace(root_node=SimpleNamespace(has_error=True))
        pack = SimpleNamespace(PackConfig=lambda **kwargs: None, configure=lambda *args: None,
            downloaded_languages=lambda: ["typescript"], get_parser=lambda language: Parser())
        with patch.object(code_context, "_parser_identity", return_value="fixture"), \
             patch.dict("sys.modules", {"tree_sitter_language_pack": pack}):
            records, status, unsupported = code_context._tree_chunks("src/broken.ts", raw,
                hashlib.sha256(raw).hexdigest(), "typescript", str(PARSER_CACHE), 12000, "policy")
        self.assertEqual(records, [])
        self.assertEqual(status, "partial-unsupported-chunks")
        self.assertEqual(len(unsupported), 1)
        span = unsupported[0]
        self.assertEqual((span["start_line"], span["end_line"]), (1, 3))
        receipt = span["source_span_receipt"]
        self.assertEqual(receipt["text"].encode(), raw)
        self.assertEqual(receipt["source_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(receipt["span_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertTrue(receipt["discovery_only"])
        self.assertEqual(span["status"], "unsupported-malformed-syntax")
        code_context._validate_unsupported_span(span, source_sha256=hashlib.sha256(raw).hexdigest(), raw=raw)
        with self.assertRaises(WorkflowError):
            code_context._validate_unsupported_span({**span, "source_span_receipt":
                {**receipt, "text": receipt["text"] + "broken"}}, raw=raw)

    def test_index_keeps_malformed_source_partial_and_never_claims_dense_coverage(self):
        source = "export function broken( {\n  return 1;\n}\n"
        self.write_source("src/broken.ts", source)
        self.commit_sources()
        pack = SimpleNamespace(PackConfig=lambda **kwargs: None, configure=lambda *args: None,
            downloaded_languages=lambda: ["typescript"],
            get_parser=lambda language: SimpleNamespace(parse=lambda raw:
                SimpleNamespace(root_node=SimpleNamespace(has_error=True))))
        with patch.object(code_context, "_parser_identity", return_value="fixture"), \
             patch.dict("sys.modules", {"tree_sitter_language_pack": pack}):
            result = code_context.code_index(str(self.root), str(self.state),
                parser_cache_dir=str(PARSER_CACHE), paths=["src/broken.ts"])
            generation, metadata = code_context._read_generation(self.root.resolve(), self.state.resolve(),
                result["generation_sha256"])
        self.assertEqual(generation, result["generation_sha256"])
        self.assertEqual(result["parser_states"]["typescript"], "partial-unsupported-chunks")
        self.assertEqual(result["indexed_chunk_count"], 0)
        self.assertEqual(metadata["unsupported_chunks"][0]["source_span_receipt"]["discovery_only"], True)
        self.assertEqual(result["semantic_state"], "unavailable")


if __name__ == "__main__":
    unittest.main()
