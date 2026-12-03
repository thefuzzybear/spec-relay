"""Tests for bounded multi-partition advisory retrieval."""

from types import SimpleNamespace
import unittest
import tempfile
import json

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.host_index import _FencedRetriever
from ub_execute.context_bundle.partition_retrieval import PartitionedAdvisoryRetriever
from ub_execute.context_bundle.retrieval import RetrievalNamespaceV1


class PartitionRetrievalTests(unittest.TestCase):
    def setUp(self):
        self.namespace = RetrievalNamespaceV1("project", "bundle", "run", "a" * 64)
        self.profile = SimpleNamespace(sha256="b" * 64, max_result_count=10,
            max_result_chars=100, timeout_ms=10000, code_query_prefix="code", document_query_prefix="document",
            max_query_tokens=512, dimension=3)
        self.active = set()
        self.revoked = False
        self.rows = {}

    def entry(self, letter, generation, hits):
        retriever = object.__new__(_FencedRetriever)
        retriever.partition_sha256 = letter * 64
        retriever.query = SimpleNamespace(namespace=self.namespace, generation_id=generation)
        permit = SimpleNamespace(namespace=self.namespace, generation_id=generation,
                                 allowed_modes={"dense"}, expires_at_monotonic=10**20)
        retriever.inner = SimpleNamespace(profile=self.profile,
            authorizer=SimpleNamespace(authorize=lambda request: permit), clock=lambda: 0)
        advisory = SimpleNamespace(build_receipt={"receipt_id": letter})
        def lease(request, action, *, extra_dependencies):
            self.assertEqual((advisory.build_receipt,), extra_dependencies)
            self.active.add(letter)
            try:
                result = action(lambda: letter in self.active and not self.revoked)
                if self.revoked:
                    raise AuthorityError("Lease revoked.")
                return result
            finally:
                self.active.remove(letter)
        def search(request, client, index, current, *, query_vector, include_source):
            self.assertEqual({"c", "d"}, self.active)
            self.assertTrue(current())
            self.assertTrue(include_source)
            self.assertEqual((1.0, 0.0, 0.0), query_vector)
            return {"qualification": "unsandboxed_unqualified", "evidence_eligible": False,
                    "profile_sha256": self.profile.sha256, "generation_id": generation,
                    "repository_partition_sha256": letter * 64, "repository_complete": False,
                    "candidate_scope": "complete", "hits": hits, "truncated": False}
        retriever._under_lease, retriever._search_user_managed = lease, search
        return retriever, advisory

    def hit(self, name, score):
        return {"record_id": name, "record_revision": 1, "content_sha256": name * 64,
                "text": name, "score": score, "source_anchor": "src/" + name,
                "source_revision": "a" * 64, "source_authority": "fixture", "record_ref": {"id": name}}

    def search(self, entries):
        return PartitionedAdvisoryRetriever(tuple(entries), self.client()).search(
            namespace=self.namespace, query="find source", query_kind="document", limit=2)

    def client(self):
        return SimpleNamespace(profile=self.profile,
            embed_batch=lambda texts, **kwargs: ((1.0, 0.0, 0.0),))

    def test_fences_all_partitions_and_merges_comparable_scores(self):
        result = self.search([self.entry("d", "two", [self.hit("b", 0.8)]),
                              self.entry("c", "one", [self.hit("a", 0.9)])])
        self.assertEqual(["a", "b"], [item["record_id"] for item in result["hits"]])
        self.assertEqual(["c" * 64, "d" * 64], [item["partition_sha256"] for item in result["partitions"]])
        self.assertFalse(result["evidence_eligible"])
        self.assertFalse(result["repository_complete"])
        self.assertFalse(self.active)

    def test_conflicting_duplicate_fails_closed(self):
        with self.assertRaises(AuthorityError):
            self.search([self.entry("c", "one", [self.hit("a", 0.9)]),
                         self.entry("d", "two", [self.hit("a", 0.7)])])
        self.assertFalse(self.active)

    def test_duplicate_truncated_prefix_uses_longer_matching_text(self):
        short = {**self.hit("a", 0.9), "text": "a", "text_truncated": True}
        long = {**self.hit("a", 0.9), "text": "abc", "text_truncated": False}
        result = self.search([self.entry("c", "one", [short]), self.entry("d", "two", [long])])
        self.assertEqual("abc", result["hits"][0]["text"])
        long["text"] = "xyz"
        with self.assertRaises(AuthorityError):
            self.search([self.entry("c", "one", [short]), self.entry("d", "two", [long])])

    def test_duplicate_partition_and_wrong_namespace_fail(self):
        first = self.entry("c", "one", [])
        with self.assertRaises(ValidationError):
            self.search([first, first])
        other = self.entry("d", "two", [])
        other[0].query.namespace = RetrievalNamespaceV1("other", "bundle", "run", "a" * 64)
        with self.assertRaises(AuthorityError):
            self.search([first, other])

    def test_unauthorized_partition_blocks_the_model_call(self):
        from unittest.mock import Mock
        first = self.entry("c", "one", [])
        second = self.entry("d", "two", [])
        second[0].inner.authorizer.authorize = lambda request: SimpleNamespace(
            namespace=self.namespace, generation_id="two", allowed_modes={"exact"}, expires_at_monotonic=10**20)
        client = self.client()
        client.embed_batch = Mock(side_effect=AssertionError("Model must not be called."))
        retriever = PartitionedAdvisoryRetriever((first, second), client)
        with self.assertRaises(AuthorityError):
            retriever.search(namespace=self.namespace, query="source", query_kind="document", limit=2)
        client.embed_batch.assert_not_called()
        self.assertFalse(self.active)

    def test_malformed_vector_count_and_result_identity_fail_closed(self):
        first = self.entry("c", "one", [self.hit("a", 0.9)])
        second = self.entry("d", "two", [self.hit("b", 0.8)])
        client = self.client()
        client.embed_batch = lambda texts, **kwargs: ()
        retriever = PartitionedAdvisoryRetriever((first, second), client)
        with self.assertRaises(ValidationError):
            retriever.search(namespace=self.namespace, query="source", query_kind="document", limit=2)
        original = second[0]._search_user_managed
        def mismatched(*args, **kwargs):
            return {**original(*args, **kwargs), "repository_complete": True}
        second[0]._search_user_managed = mismatched
        with self.assertRaises(AuthorityError):
            self.search([first, second])
        self.assertFalse(self.active)

    def test_revoked_lease_prevents_delivery_and_releases_other_leases(self):
        first = self.entry("c", "one", [self.hit("a", 0.9)])
        second = self.entry("d", "two", [self.hit("b", 0.8)])
        original = second[0]._search_user_managed
        def revoke(*args, **kwargs):
            result = original(*args, **kwargs)
            self.revoked = True
            return result
        second[0]._search_user_managed = revoke
        with self.assertRaises(AuthorityError):
            self.search([first, second])
        self.assertFalse(self.active)

    def test_public_tool_uses_only_configured_partitions(self):
        from ub_execute.runtime import Runtime
        from ub_execute.tools import call
        with tempfile.TemporaryDirectory() as state:
            runtime = Runtime(state)
            runtime.context_partition_retriever = PartitionedAdvisoryRetriever((
                self.entry("c", "one", [self.hit("a", 0.9)]),
                self.entry("d", "two", [self.hit("b", 0.8)])), self.client())
            request = {"namespace": self.namespace.__dict__, "query": "find source",
                       "query_kind": "document", "limit": 2}
            result = call(runtime, "context_retrieve_partitions_user_managed", {"request": request})
            self.assertEqual(["a", "b"], [item["record_id"] for item in result["hits"]])
            self.assertFalse(result["evidence_eligible"])
            with self.assertRaises(Exception):
                call(runtime, "context_retrieve_partitions_user_managed", {"request": {**request, "paths": []}})

    def test_outer_deadline_cancels_a_partition_and_releases_leases(self):
        from unittest.mock import patch
        clock = [0.0]
        first = self.entry("c", "one", [self.hit("a", 0.9)])
        second = self.entry("d", "two", [self.hit("b", 0.8)])
        def late(request, client, index, current, *, query_vector, include_source):
            clock[0] = 11.0
            self.assertFalse(current())
            raise TimeoutError("Cancelled by the shared deadline.")
        second[0]._search_user_managed = late
        with patch("ub_execute.context_bundle.partition_retrieval.time.monotonic", side_effect=lambda: clock[0]):
            with self.assertRaises(TimeoutError):
                self.search([first, second])
        self.assertFalse(self.active)

    def test_deadline_is_checked_after_all_lease_releases(self):
        from unittest.mock import patch
        clock = [0.0]
        first = self.entry("c", "one", [self.hit("a", 0.9)])
        second = self.entry("d", "two", [self.hit("b", 0.8)])
        original = first[0]._under_lease
        def slow_release(*args, **kwargs):
            result = original(*args, **kwargs)
            clock[0] = 11.0
            return result
        first[0]._under_lease = slow_release
        with patch("ub_execute.context_bundle.partition_retrieval.time.monotonic", side_effect=lambda: clock[0]):
            with self.assertRaises(TimeoutError):
                self.search([first, second])
        self.assertFalse(self.active)

    def test_host_composition_pins_each_child_and_checks_model_credentials(self):
        from unittest.mock import patch
        from ub_execute.context_bundle.host_config import _compose_partition_hosts
        client = SimpleNamespace(profile=self.profile, wire_model_id="model", _api_key=None)
        first = self.entry("c", "one", [])
        second = self.entry("d", "two", [])
        children = [SimpleNamespace(context_user_managed_mlx=client, context_retriever=entry[0],
                                    context_advisory_index=entry[1]) for entry in (first, second)]
        parent = SimpleNamespace(context_user_managed_mlx=client)
        configs = [{"config_path": "/private/a", "config_sha256": "a" * 64},
                   {"config_path": "/private/b", "config_sha256": "b" * 64}]
        with patch("ub_execute.context_bundle.host_config.compose_host_runtime", side_effect=children) as compose:
            _compose_partition_hosts(parent, "/private/state", False, configs)
        self.assertIsInstance(parent.context_partition_retriever, PartitionedAdvisoryRetriever)
        self.assertEqual([False, False], [call.kwargs["_allow_partition_hosts"] for call in compose.call_args_list])
        self.assertEqual([item["config_sha256"] for item in configs],
                         [call.kwargs["config_sha256"] for call in compose.call_args_list])
        children[1].context_user_managed_mlx = SimpleNamespace(profile=self.profile, wire_model_id="other", _api_key=None)
        with patch("ub_execute.context_bundle.host_config.compose_host_runtime", side_effect=children):
            with self.assertRaises(AuthorityError):
                _compose_partition_hosts(SimpleNamespace(context_user_managed_mlx=client), "/private/state", False, configs)

    def test_child_host_cannot_nest_hosts_or_start_an_engine(self):
        from unittest.mock import patch
        from ub_execute.context_bundle.host_config import compose_host_runtime
        base = {"version": 1, "socket_path": "/private/unused", "host_public_key_path": "/private/key",
                "host_public_key_sha256": "a" * 64, "openssl_path": "/usr/bin/openssl",
                "openssl_sha256": "b" * 64, "check_catalog": [], "check_catalog_sha256": "c" * 64}
        for extra in ({"advisory_partition_hosts": []}, {"native_mlx": {}}, {"walkthrough": {}}):
            with self.subTest(extra=extra), patch("ub_execute.context_bundle.host_config._pinned",
                    return_value=json.dumps({**base, **extra}).encode()):
                with self.assertRaises(ValidationError):
                    compose_host_runtime("/private/state", False, config_path="/private/config",
                                         config_sha256="d" * 64, _allow_partition_hosts=False)

    def test_task_page_advisory_is_separate_and_requires_the_same_plan(self):
        from pathlib import Path
        from unittest.mock import Mock
        from ub_execute.context_bundle.index_sources import RepositoryIndexSourceLoader
        from ub_execute.runtime import Runtime
        from ub_execute.tools import call

        with tempfile.TemporaryDirectory() as state:
            runtime = Runtime(state)
            entries = (self.entry("c", "one", []), self.entry("d", "two", []))
            store_path = Path(state) / "context.sqlite"
            for entry, _ in entries:
                loader = object.__new__(RepositoryIndexSourceLoader)
                loader.planning = SimpleNamespace(stream="plan")
                loader.store = SimpleNamespace(path=store_path)
                loader.namespace = self.namespace
                entry.inner.source_is_current = loader.source_is_current
            runtime.context_partition_retriever = PartitionedAdvisoryRetriever(entries, self.client())
            runtime._context_planning_store = Mock(return_value=SimpleNamespace(_store=SimpleNamespace(path=store_path)))
            state_value = {"frozen": True, "event_head_sha256": "a" * 64, "event_revision": 3}
            runtime._context_planning_state = Mock(return_value=state_value)
            page = {"page_sha256": "b" * 64, "content": {"task": "do work"}}
            runtime.context_task_page = Mock(return_value=page)
            advisory = {"qualification": "unsandboxed_unqualified", "evidence_eligible": False,
                        "repository_complete": False, "hits": []}
            runtime.context_retrieve_partitions_user_managed = Mock(return_value=advisory)
            request = {"page": {"stream": "plan", "revision_sha256": "a" * 64}, "query": {}}
            result = call(runtime, "context_task_page_with_advisory", {"request": request})
            self.assertEqual(page, result["task_page"])
            self.assertEqual(advisory, result["advisory_context"])
            self.assertEqual(64, len(result["combined_content_sha256"]))
            self.assertFalse(result["evidence_eligible"])
            self.assertEqual("mixed_authorized_page_unqualified_advisory", result["qualification"])
            entries[1][0].inner.source_is_current.__self__.planning.stream = "another-plan"
            runtime.context_retrieve_partitions_user_managed.reset_mock()
            with self.assertRaises(Exception):
                call(runtime, "context_task_page_with_advisory", {"request": request})
            runtime.context_retrieve_partitions_user_managed.assert_not_called()
            entries[1][0].inner.source_is_current.__self__.planning.stream = "plan"
            runtime._context_planning_state = Mock(side_effect=[state_value, {**state_value, "event_revision": 4}])
            with self.assertRaises(Exception):
                call(runtime, "context_task_page_with_advisory", {"request": request})


if __name__ == "__main__":
    unittest.main()
