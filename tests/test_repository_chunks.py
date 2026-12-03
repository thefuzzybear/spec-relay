"""Tests for opt-in, independently authorized repository chunks."""

from types import SimpleNamespace
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.identity import sha256_bytes
from ub_execute.context_bundle.index_sources import (
    RepositoryIndexSourceLoader, repository_chunking_policy_sha256, repository_file_chunks, repository_partition_sha256,
)
from ub_execute.context_bundle.local_retrieval_authority import index_source_digest
from ub_execute.context_bundle.retrieval import IndexBuildRequestV1, RetrievalNamespaceV1, _require_indexable_inputs
from ub_execute.context_bundle.host_index import compose_source_retrieval, _partition_plan
from ub_execute.context_bundle.host_config import _artifact_receipts


class RepositoryChunkTests(unittest.TestCase):
    def setUp(self):
        self.namespace = RetrievalNamespaceV1("project", "bundle", "run", "a" * 64)
        self.raw = "ab😀çd漢efgh".encode()
        self.entry = SimpleNamespace(path="src/example.py", raw_sha256=sha256_bytes(self.raw),
                                     byte_length=len(self.raw), mode=0o644)

    def chunks(self, limit=5, raw=None):
        return tuple(repository_file_chunks(self.namespace, "a" * 64, self.entry,
                                            self.raw if raw is None else raw, limit))

    def test_chunks_preserve_exact_utf8_and_have_stable_independent_identities(self):
        chunks = self.chunks()
        self.assertGreater(len(chunks), 1)
        self.assertEqual(self.raw, b"".join(item.text.encode() for item in chunks))
        self.assertTrue(all(len(item.text.encode()) <= 5 for item in chunks))
        self.assertEqual(chunks, self.chunks())
        self.assertEqual(len(chunks), len({item.ref for item in chunks}))
        self.assertTrue(all(item.ref.kind == "repository_file_chunk" for item in chunks))
        self.assertTrue(all(item.exact_keys == ("src/example.py",) for item in chunks))
        self.assertNotEqual(chunks[0].ref, self.chunks(6)[0].ref)
        self.assertNotEqual(repository_chunking_policy_sha256(5), repository_chunking_policy_sha256(6))

    def test_each_chunk_requires_its_own_source_permission(self):
        chunks = self.chunks()
        allowed = {index_source_digest(chunks[0])}
        class Policy:
            def require_indexable(self, item):
                if index_source_digest(item) not in allowed:
                    raise AuthorityError("The host denied this source.")
                return True
        loader = object.__new__(RepositoryIndexSourceLoader)
        loader.namespace, loader.source_policy = self.namespace, Policy()
        loader._verified_inputs = lambda: chunks
        request = IndexBuildRequestV1(self.namespace, (chunks[0].ref,))
        self.assertEqual((chunks[0],), loader.load_index_inputs(request))
        with self.assertRaises(AuthorityError):
            loader.load_index_inputs(IndexBuildRequestV1(self.namespace, (chunks[1].ref,)))
        loader._verified_inputs = lambda: (chunks[1],)
        with self.assertRaises(AuthorityError):
            loader.load_index_inputs(request)

    def test_invalid_bytes_and_sizes_fail_closed(self):
        with self.assertRaises(AuthorityError):
            self.chunks(raw=self.raw + b"x")
        for size in (0, 3, 12001, True):
            with self.subTest(size=size), self.assertRaises(ValidationError):
                repository_chunking_policy_sha256(size)

    def test_host_rejects_a_chunk_policy_not_bound_to_the_profile(self):
        fields = {"baseline", "artifact_budget", "source_budget", "planning_stream", "history_stream",
                  "source_receipts", "approval_receipts", "profile_receipt", "classification_contexts", "policy_sha256"}
        config = {key: None for key in fields}
        config["repository_chunk_bytes"] = 2000
        runtime = SimpleNamespace(context_retrieval_authorizer=object(),
                                  context_retrieval_profile=SimpleNamespace(
                                      chunking_policy_sha256="f" * 64, max_document_chars=12000))
        with self.assertRaises(AuthorityError):
            compose_source_retrieval(runtime, config)

    def test_false_batch_admission_is_rejected(self):
        authority = SimpleNamespace(require_indexable_batch=lambda items: False)
        with self.assertRaises(AuthorityError):
            _require_indexable_inputs(authority, self.chunks())

    def test_partition_identity_binds_policy_baseline_and_exact_paths(self):
        policy = repository_chunking_policy_sha256(2000)
        first = repository_partition_sha256("a" * 64, policy, ("src/a.py",))
        self.assertNotEqual(first, repository_partition_sha256("b" * 64, policy, ("src/a.py",)))
        self.assertNotEqual(first, repository_partition_sha256("a" * 64, policy, ("src/b.py",)))
        self.assertNotEqual(first, repository_partition_sha256("a" * 64,
            repository_chunking_policy_sha256(1999), ("src/a.py",)))
        with self.assertRaises(ValidationError):
            repository_partition_sha256("a" * 64, policy, ("src/b.py", "src/a.py"))

    def test_pinned_receipt_file_is_bounded_private_and_exact(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipts.json"
            values = {f"receipt-{index}": {"fixture": "x" * 1200} for index in range(300)}
            payload = json.dumps(values).encode()
            self.assertGreater(len(payload), 256 * 1024)
            path.write_bytes(payload)
            path.chmod(0o600)
            config = {"profile_artifact_receipts_file": {"path": str(path),
                      "sha256": hashlib.sha256(payload).hexdigest()}}
            self.assertEqual(values, _artifact_receipts(config))
            with self.assertRaises(ValidationError):
                _artifact_receipts({**config, "profile_artifact_receipts": {}})
            path.write_bytes(payload + b" ")
            with self.assertRaises(AuthorityError):
                _artifact_receipts(config)
            path.write_bytes(payload)
            path.chmod(0o644)
            with self.assertRaises(AuthorityError):
                _artifact_receipts(config)

    def test_partition_plan_file_is_private_pinned_and_exclusive(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            value = {"partitions": [], "reserved_sources": 0, "reserved_bytes": 0}
            payload = json.dumps(value).encode()
            path.write_bytes(payload)
            path.chmod(0o600)
            config = {"repository_partition_plan_file": {"path": str(path),
                      "sha256": hashlib.sha256(payload).hexdigest()}}
            self.assertEqual(value, _partition_plan(config))
            with self.assertRaises(ValidationError):
                _partition_plan({**config, "repository_partition_plan": value})
            path.write_bytes(payload + b" ")
            with self.assertRaises(AuthorityError):
                _partition_plan(config)
            path.write_bytes(payload)
            path.chmod(0o644)
            with self.assertRaises(AuthorityError):
                _partition_plan(config)


if __name__ == "__main__":
    unittest.main()
