"""Behavior tests for the authorized local retrieval boundary."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import test_bundle_core as _context_test_bootstrap  # noqa: F401
import test_bundle_execution as _p3_context_fixture

from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.identity import RecordRef
from ub_execute.context_bundle.context import build_task_briefing
from ub_execute.context_bundle.retrieval import (
    HybridContextRetriever, IndexInputV1, RetrievalNamespaceV1, RetrievalPermitV1,
    MlxAdapterStatusV1, RetrievalGraphRelationV1, RetrievalHitV1, RetrievalProfileV1,
    RetrievalRecordV1, RetrievalRequestV1,
    RetrievalResultV1, RetrievalSnapshotV1,
    SQLiteRetrievalIndex, build_index_generation,
)


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


PROFILE = RetrievalProfileV1(
    profile_id="embeddinggemma-2-test-v1", model_id="google/embeddinggemma-2",
    checkpoint_sha256=sha("checkpoint"), tokenizer_sha256=sha("tokenizer"),
    inference_sha256=sha("inference"), normalization_id="l2_unit_v1", dimension=3,
    document_prefix="title: {title}\ntext: ", code_query_prefix="task: code retrieval | query: ",
    document_query_prefix="task: document retrieval | query: ", chunking_policy_sha256=sha("chunking"),
    max_result_count=10, max_candidate_records=20, max_result_chars=256,
)
NAMESPACE = RetrievalNamespaceV1("project-a", "bundle-a", "run-a", sha("base"), sha("overlay"))


def record(name: str, *, vector=None, exact_keys=(), namespace=NAMESPACE, generation="g1", text=None):
    body = text or f"content for {name}"
    return RetrievalRecordV1(
        namespace=namespace, generation_id=generation, profile_sha256=PROFILE.sha256,
        ref=RecordRef(name, 1, "contract", 1, sha(body)), source_revision="rev-1",
        source_state="accepted", authority="approved", source_anchor=f"{name}:1",
        content_sha256=sha(body), text=body,
        exact_keys=tuple(exact_keys), vector=tuple(vector) if vector is not None else None,
    )


class _Authorizer:
    def __init__(self, modes=frozenset({"exact", "fts5", "dense"}), *, wrong_scope=False,
                 max_candidates=20):
        self.modes = modes
        self.wrong_scope = wrong_scope
        self.max_candidates = max_candidates
        self.calls = 0

    def authorize(self, request):
        self.calls += 1
        namespace = RetrievalNamespaceV1("other", "bundle-a", "run-a", sha("base")) if self.wrong_scope else request.namespace
        return RetrievalPermitV1(namespace, request.generation_id, self.modes, self.max_candidates, 1000)


class _Index:
    def __init__(self, snapshot):
        self.value = snapshot
        self.calls = 0

    def search_snapshot(self, request, allowed_modes, max_records):
        self.calls += 1
        self.last_request = request
        self.allowed_modes = allowed_modes
        return self.value


class _Embedder:
    def __init__(self, vector=(1.0, 0.0, 0.0), *, profile=PROFILE, state="ready", max_batch=8):
        self.vector = vector
        self.profile = profile
        self.state = state
        self.max_batch = max_batch
        self.calls = []

    def status(self):
        return MlxAdapterStatusV1(
            self.state, self.profile.sha256 if self.state == "ready" else None,
            self.profile.model_id if self.state == "ready" else None,
            self.profile.dimension if self.state == "ready" else None, self.max_batch,
        )

    def embed_batch(self, texts, *, prefix, max_tokens, timeout_ms, cancellation):
        self.calls.append((tuple(texts), prefix, max_tokens, timeout_ms))
        if cancellation():
            raise TimeoutError("cancelled")
        return [self.vector for _ in texts]


class _Admission:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = 0

    def require_admitted(self, profile, generation_id):
        self.calls += 1
        if self.fail:
            raise AuthorityError("profile has no current admission receipt")


class _InputAuthority:
    def __init__(self, deny=False):
        self.deny = deny
        self.calls = 0

    def require_indexable(self, item):
        self.calls += 1
        if self.deny:
            raise AuthorityError("source data is restricted")


def snapshot(records, *, lexical=(), semantic="ready", graph=(), namespace=NAMESPACE, generation="g1", profile_sha=None):
    return RetrievalSnapshotV1(namespace, generation, profile_sha or PROFILE.sha256,
                               PROFILE.lexical_policy_id, semantic, tuple(records),
                               tuple(lexical), tuple(graph), len(records), True)


def service(index, *, authorizer=None, embedder=None, admission=None, current=lambda item: True):
    return HybridContextRetriever(
        profile=PROFILE, authorizer=authorizer or _Authorizer(), index=index,
        embedder=embedder, admission=admission, source_is_current=current,
        clock=lambda: 10.0,
    )


def request(**kwargs):
    return RetrievalRequestV1(namespace=NAMESPACE, generation_id="g1", query="contract query",
                              query_kind="document", **kwargs)


class HybridRetrievalTests(unittest.TestCase):
    def test_exact_fts_dense_fusion_returns_each_score_component_and_stable_order(self):
        rows = (record("lex", vector=(0.0, 1.0, 0.0)),
                record("dense", vector=(1.0, 0.0, 0.0)),
                record("exact", exact_keys=("REQ-1",), vector=(0.0, 0.0, 1.0)))
        index = _Index(snapshot(rows, lexical=("lex", "dense")))
        embedder = _Embedder()
        result = service(index, embedder=embedder, admission=_Admission()).search(
            request(exact_terms=("REQ-1",)))
        self.assertEqual("hybrid", result.retrieval_mode)
        self.assertEqual("ready", result.semantic_state)
        exact_hit = next(hit for hit in result.hits if hit.record.ref.id == "exact")
        self.assertEqual(1, exact_hit.exact_rank)
        self.assertEqual(1, next(hit for hit in result.hits if hit.record.ref.id == "lex").lexical_rank)
        dense_hit = next(hit for hit in result.hits if hit.record.ref.id == "dense")
        self.assertEqual(1, dense_hit.dense_rank)
        self.assertAlmostEqual(1.0, dense_hit.dense_score)
        self.assertEqual(PROFILE.document_query_prefix, embedder.calls[0][1])

    def test_code_queries_use_explicit_code_prefix(self):
        embedder = _Embedder()
        service(_Index(snapshot((record("x", vector=(1.0, 0.0, 0.0)),))),
                embedder=embedder, admission=_Admission()).search(
                    RetrievalRequestV1(NAMESPACE, "g1", "x", "code"))
        self.assertEqual(PROFILE.code_query_prefix, embedder.calls[0][1])

    def test_profile_without_admission_returns_lexical_only_unavailable(self):
        rows = (record("x", vector=(1.0, 0.0, 0.0)),)
        index = _Index(snapshot(rows, lexical=("x",)))
        result = service(index, embedder=_Embedder(),
                         admission=None).search(request())
        self.assertEqual("lexical_only", result.retrieval_mode)
        self.assertEqual("unavailable", result.semantic_state)
        self.assertIsNone(result.hits[0].dense_rank)
        self.assertEqual("contract query", index.last_request.query)

    def test_unavailable_or_profile_mismatched_mlx_worker_is_not_used(self):
        index = _Index(snapshot((record("x", vector=(1.0, 0.0, 0.0)),), lexical=("x",)))
        unavailable = _Embedder(state="unavailable")
        result = service(index, embedder=unavailable, admission=_Admission()).search(request())
        self.assertEqual("unavailable", result.semantic_state)
        self.assertEqual("lexical_only", result.retrieval_mode)
        self.assertEqual([], unavailable.calls)
        wrong_profile = RetrievalProfileV1(**{**PROFILE.__dict__, "model_id": "other/model"})
        mismatch = _Embedder(profile=wrong_profile)
        result = service(index, embedder=mismatch, admission=_Admission()).search(request())
        self.assertEqual("unavailable", result.semantic_state)
        self.assertEqual([], mismatch.calls)

    def test_required_semantic_blocks_if_profile_is_not_admitted(self):
        with self.assertRaisesRegex(AuthorityError, "required"):
            service(_Index(snapshot((record("x", vector=(1.0, 0.0, 0.0)),))),
                    embedder=_Embedder(), admission=_Admission(fail=True)).search(
                        request(require_semantic=True))

    def test_incomplete_corpus_cannot_claim_exact_dense_readiness(self):
        row = record("x", vector=(1.0, 0.0, 0.0))
        partial = RetrievalSnapshotV1(NAMESPACE, "g1", PROFILE.sha256,
                                      PROFILE.lexical_policy_id, "unavailable", (row,), ("x",), (),
                                      21, False)
        with self.assertRaisesRegex(AuthorityError, "required"):
            service(_Index(partial), embedder=_Embedder(), admission=_Admission()).search(
                request(require_semantic=True))

    def test_authorization_precedes_index_access_and_binds_exact_scope(self):
        index = _Index(snapshot(()))
        with self.assertRaises(AuthorityError):
            service(index, authorizer=_Authorizer(wrong_scope=True)).search(request())
        self.assertEqual(0, index.calls)

    def test_wrong_record_namespace_and_generation_are_rejected(self):
        foreign = record("foreign", namespace=RetrievalNamespaceV1("p2", "b", "r", sha("base")))
        with self.assertRaisesRegex(ValidationError, "another scope"):
            service(_Index(snapshot((foreign,)))).search(request())
        wrong_gen = record("old", generation="old-generation")
        with self.assertRaisesRegex(ValidationError, "another scope"):
            service(_Index(snapshot((wrong_gen,)))).search(request())

    def test_stale_source_blocks_ranking(self):
        with self.assertRaisesRegex(ValidationError, "stale"):
            service(_Index(snapshot((record("stale"),))), current=lambda item: False).search(request())

    def test_request_bounds_and_permit_expiry_are_enforced(self):
        with self.assertRaisesRegex(ValidationError, "character limit"):
            service(_Index(snapshot(()))).search(RetrievalRequestV1(
                NAMESPACE, "g1", "q" * (PROFILE.max_query_chars + 1), "document"))
        expired = _Authorizer()
        expired.authorize = lambda req: RetrievalPermitV1(req.namespace, req.generation_id,
                                                          frozenset({"fts5"}), 2, 9.0)
        with self.assertRaises(AuthorityError):
            service(_Index(snapshot(())), authorizer=expired).search(request())

    def test_exact_only_mode_never_calls_embedder_and_uses_stable_id_order(self):
        embedder = _Embedder()
        rows = (record("b", exact_keys=("x",)), record("a", exact_keys=("x",)))
        result = service(_Index(snapshot(rows, semantic="unavailable")),
                         authorizer=_Authorizer(frozenset({"exact"})),
                         embedder=embedder).search(request(exact_terms=("x",)))
        self.assertEqual("exact_only", result.retrieval_mode)
        self.assertEqual(["a", "b"], [hit.record.ref.id for hit in result.hits])
        self.assertEqual([], embedder.calls)

    def test_typed_context_graph_expands_ranked_seeds_with_bounded_provenance(self):
        rows = (record("seed", exact_keys=("needle",)), record("linked"), record("far"))
        graph = (RetrievalGraphRelationV1("seed", "linked", "implements"),
                 RetrievalGraphRelationV1("linked", "far", "depends_on"))
        result = service(_Index(snapshot(rows, graph=graph, semantic="unavailable")),
                         authorizer=_Authorizer(frozenset({"exact", "graph"}))).search(
                             request(exact_terms=("needle",)))
        related = next(hit for hit in result.hits if hit.record.ref.id == "linked")
        self.assertEqual(1, related.graph_rank)

    def test_invalid_dimensions_and_non_unit_vectors_fail_closed(self):
        bad = record("x", vector=(1.0, 0.0))
        with self.assertRaisesRegex(ValidationError, "dimension"):
            service(_Index(snapshot((bad,))), embedder=_Embedder(), admission=_Admission()).search(request())
        embedder = _Embedder(vector=(2.0, 0.0, 0.0))
        with self.assertRaisesRegex(ValidationError, "unit-normalization"):
            service(_Index(snapshot((record("x", vector=(1.0, 0.0, 0.0)),))),
                    embedder=embedder, admission=_Admission()).search(request())

    def test_result_text_obeys_total_character_budget(self):
        rows = (record("a", text="a" * 200), record("b", text="b" * 200))
        result = service(_Index(snapshot(rows, lexical=("a", "b"))),
                         authorizer=_Authorizer(frozenset({"fts5"}))).search(request())
        self.assertLessEqual(sum(len(hit.record.text) for hit in result.hits), PROFILE.max_result_chars)
        self.assertTrue(result.truncated)


class IndexGenerationTests(unittest.TestCase):
    class Writer:
        def __init__(self):
            self.generation = "new-generation"
            self.batches = []
            self.published = False
            self.aborted = False

        def begin(self, namespace, profile_sha256, expected_active_generation):
            self.begin_args = (namespace, profile_sha256, expected_active_generation)
            return self.generation

        def add_batch(self, generation_id, records):
            self.batches.append((generation_id, tuple(records)))

        def publish(self, generation_id, *, expected_active_generation):
            self.published = (generation_id, expected_active_generation)

        def abort(self, generation_id):
            self.aborted = generation_id

    def inputs(self, count=3):
        return tuple(IndexInputV1(NAMESPACE, RecordRef(f"doc-{i}", 1, "source", 1, sha(f"d{i}")),
                                  "revision-1", "accepted", "approved", f"doc-{i}:1", f"text {i}")
                     for i in range(count))

    def test_build_embeds_batches_and_publishes_with_expected_generation(self):
        writer, embedder = self.Writer(), _Embedder()
        new_profile = RetrievalProfileV1(**{**PROFILE.__dict__, "max_batch": 2})
        embedder.profile = new_profile
        result = build_index_generation(namespace=NAMESPACE, inputs=self.inputs(), profile=new_profile,
                                        embedder=embedder, admission=_Admission(),
                                        input_authority=_InputAuthority(), writer=writer,
                                        expected_active_generation="old-generation")
        self.assertEqual("new-generation", result)
        self.assertEqual([2, 1], [len(batch) for _, batch in writer.batches])
        self.assertTrue(writer.published)
        self.assertFalse(writer.aborted)
        self.assertEqual(2, len(embedder.calls))
        self.assertEqual([2, 1], [len(batch[0]) for batch in embedder.calls])
        self.assertTrue(all(call[1] == new_profile.document_prefix for call in embedder.calls))

    def test_embedding_batches_respect_the_adapter_cap_below_profile_limit(self):
        writer, embedder = self.Writer(), _Embedder(max_batch=2)
        result = build_index_generation(
            namespace=NAMESPACE, inputs=self.inputs(5), profile=PROFILE,
            embedder=embedder, admission=_Admission(),
            input_authority=_InputAuthority(), writer=writer,
        )
        self.assertEqual("new-generation", result)
        self.assertEqual([2, 2, 1], [len(batch[0]) for batch in embedder.calls])
        self.assertEqual([2, 2, 1], [len(batch) for _, batch in writer.batches])

    def test_sqlite_fts_generation_persists_records_and_publishes_atomically(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "retrieval.sqlite3"
            writer = SQLiteRetrievalIndex(path)
            generation = build_index_generation(
                namespace=NAMESPACE, inputs=self.inputs(5), profile=PROFILE,
                embedder=_Embedder(), admission=_Admission(),
                input_authority=_InputAuthority(), writer=writer,
            )
            reopened = SQLiteRetrievalIndex(path)
            snapshot = reopened.search_snapshot(
                RetrievalRequestV1(NAMESPACE, generation, "text 1", "document"),
                frozenset({"fts5", "dense"}), 10,
            )
            self.assertEqual(generation, snapshot.generation_id)
            self.assertTrue(snapshot.complete)
            self.assertEqual("ready", snapshot.semantic_state)
            self.assertEqual(5, len(snapshot.records))
            self.assertEqual("doc-1", snapshot.lexical_ranked_ids[0])
            self.assertEqual("text 1", next(
                item.text for item in snapshot.records if item.ref.id == "doc-1"))
            result = service(
                reopened, authorizer=_Authorizer(frozenset({"exact", "fts5", "dense"})),
                embedder=_Embedder(), admission=_Admission(),
            ).search(RetrievalRequestV1(
                NAMESPACE, generation, "text 1", "document", exact_terms=("doc-3",),
            ))
            self.assertEqual("hybrid", result.retrieval_mode)
            self.assertEqual(1, next(
                hit.exact_rank for hit in result.hits if hit.record.ref.id == "doc-3"))
            self.assertIsNotNone(next(
                hit.lexical_rank for hit in result.hits if hit.record.ref.id == "doc-1"))
            self.assertIsNotNone(next(
                hit.dense_rank for hit in result.hits if hit.record.ref.id == "doc-0"))
            lexical_only = service(
                reopened, authorizer=_Authorizer(frozenset({"fts5"})),
                embedder=_Embedder(), admission=_Admission(),
            ).search(RetrievalRequestV1(NAMESPACE, generation, "text 1", "document"))
            self.assertEqual("lexical_only", lexical_only.retrieval_mode)
            self.assertEqual("unavailable", lexical_only.semantic_state)
            self.assertTrue(all(hit.record.vector is None and hit.dense_rank is None
                                for hit in lexical_only.hits))

    def test_sqlite_exact_matches_get_candidate_slots_before_fts_fill(self):
        with tempfile.TemporaryDirectory() as root:
            writer = SQLiteRetrievalIndex(Path(root) / "retrieval.sqlite3")
            generation = writer.begin(NAMESPACE, PROFILE.sha256, None)
            rows = []
            for record_id, body in (("a", "common lexical text"),
                                    ("b", "common lexical text"),
                                    ("z-target", "approved target record")):
                rows.append(RetrievalRecordV1(
                    namespace=NAMESPACE, generation_id=generation, profile_sha256=PROFILE.sha256,
                    ref=RecordRef(record_id, 1, "source", 1, sha(body)),
                    source_revision="rev-1", source_state="accepted", authority="approved",
                    source_anchor=record_id + ":1", content_sha256=sha(body), text=body,
                ))
            writer.add_batch(generation, rows)
            writer.publish(generation, expected_active_generation=None)
            result = service(
                writer, authorizer=_Authorizer(frozenset({"exact", "fts5"}), max_candidates=2),
            ).search(RetrievalRequestV1(
                NAMESPACE, generation, "common", "document", exact_terms=("z-target",),
            ))
            self.assertEqual(2, len(result.hits))
            target = next(hit for hit in result.hits if hit.record.ref.id == "z-target")
            self.assertEqual(1, target.exact_rank)
            self.assertEqual(1, next(hit.lexical_rank for hit in result.hits
                                    if hit.record.ref.id in {"a", "b"}))

    def test_sqlite_generation_publish_uses_active_generation_compare_and_swap(self):
        with tempfile.TemporaryDirectory() as root:
            writer = SQLiteRetrievalIndex(Path(root) / "retrieval.sqlite3")
            first = writer.begin(NAMESPACE, PROFILE.sha256, None)
            second = writer.begin(NAMESPACE, PROFILE.sha256, None)
            writer.add_batch(first, ())
            writer.publish(first, expected_active_generation=None)
            with self.assertRaisesRegex(AuthorityError, "changed"):
                writer.publish(second, expected_active_generation=None)
            writer.abort(second)
            with self.assertRaises(AuthorityError):
                writer.search_snapshot(
                    RetrievalRequestV1(NAMESPACE, second, "query", "document"),
                    frozenset({"fts5"}), 10,
                )

    def test_sqlite_abort_removes_private_generation_records_and_fts_rows(self):
        with tempfile.TemporaryDirectory() as root:
            writer = SQLiteRetrievalIndex(Path(root) / "retrieval.sqlite3")
            generation = writer.begin(NAMESPACE, PROFILE.sha256, None)
            row = self.inputs(1)[0]
            writer.add_batch(generation, (RetrievalRecordV1(
                namespace=NAMESPACE, generation_id=generation, profile_sha256=PROFILE.sha256,
                ref=row.ref, source_revision=row.source_revision,
                source_state=row.source_state, authority=row.authority,
                source_anchor=row.source_anchor, content_sha256=sha(row.text), text=row.text,
                exact_keys=row.exact_keys, vector=(1.0, 0.0, 0.0),
            ),))
            writer.abort(generation)
            with self.assertRaises(AuthorityError):
                writer.search_snapshot(
                    RetrievalRequestV1(NAMESPACE, generation, row.text, "document"),
                    frozenset({"fts5"}), 10,
                )

    def test_build_failure_aborts_without_publication(self):
        writer = self.Writer()
        with self.assertRaises(AuthorityError):
            build_index_generation(namespace=NAMESPACE, inputs=self.inputs(), profile=PROFILE,
                                   embedder=_Embedder(), admission=_Admission(fail=True),
                                   input_authority=_InputAuthority(), writer=writer)
        self.assertEqual("new-generation", writer.aborted)
        self.assertFalse(writer.published)

    def test_cross_namespace_index_input_is_rejected_before_generation(self):
        writer = self.Writer()
        foreign = IndexInputV1(RetrievalNamespaceV1("other", "b", "r", sha("base")),
                               RecordRef("doc", 1, "source", 1, sha("x")),
                               "revision", "accepted", "approved", "doc:1", "text")
        with self.assertRaises(AuthorityError):
            build_index_generation(namespace=NAMESPACE, inputs=(foreign,), profile=PROFILE,
                                   embedder=_Embedder(), admission=_Admission(),
                                   input_authority=_InputAuthority(), writer=writer)
        self.assertFalse(hasattr(writer, "begin_args"))

    def test_build_cancellation_aborts_generation(self):
        writer = self.Writer()
        with self.assertRaises(TimeoutError):
            build_index_generation(namespace=NAMESPACE, inputs=self.inputs(), profile=PROFILE,
                                   embedder=_Embedder(), admission=_Admission(),
                                   input_authority=_InputAuthority(), writer=writer,
                                   cancellation=lambda: True)
        self.assertEqual("new-generation", writer.aborted)
        self.assertFalse(writer.published)

    def test_restricted_input_is_rejected_before_embedding_or_storage(self):
        writer, embedder = self.Writer(), _Embedder()
        with self.assertRaises(AuthorityError):
            build_index_generation(namespace=NAMESPACE, inputs=self.inputs(1), profile=PROFILE,
                                   embedder=embedder, admission=_Admission(),
                                   input_authority=_InputAuthority(deny=True), writer=writer)
        self.assertFalse(hasattr(writer, "begin_args"))
        self.assertEqual([], embedder.calls)


class TaskContextBridgeTests(unittest.TestCase):
    def _result(self, generation="g1"):
        snapshot = _p3_context_fixture._snapshot()
        supporting = next(item for item in snapshot.records if item.id == "CONCEPT-SUPPORT")
        text = "Reviewers use relevant task context packets and history."
        indexed = RetrievalRecordV1(
            namespace=NAMESPACE, generation_id=generation, profile_sha256=PROFILE.sha256,
            ref=supporting.reference(), source_revision="plan-1", source_state="accepted",
            authority="approved", source_anchor="CONCEPT-SUPPORT#meaning",
            content_sha256=sha(text), text=text, vector=(1.0, 0.0, 0.0),
        )
        hit = RetrievalHitV1(indexed, 0.04, None, 2, 1, None, 0.99)
        return snapshot, RetrievalResultV1(NAMESPACE, generation, PROFILE.sha256, "rrf-v1",
                                           "ready", "hybrid", (hit,), False)

    def test_retrieval_scores_and_provenance_enter_the_bounded_task_packet(self):
        snapshot, result = self._result()
        packet = build_task_briefing(
            snapshot, "TASK-P3", revision_sha256="b" * 64,
            retrieval_result=result, retrieval_namespace=NAMESPACE,
            retrieval_generation_id="g1",
        )
        self.assertEqual("hybrid", packet.retrieval_mode)
        self.assertIn("CONCEPT-SUPPORT", {ref.id for ref in packet.record_refs})
        rows = [row for page in packet.pages for section in page.content["sections"]
                for row in section["records"]]
        support = next(row for row in rows if row["reference"]["id"] == "CONCEPT-SUPPORT")
        self.assertEqual(1, support["retrieval_evidence"]["dense_rank"])
        self.assertEqual("CONCEPT-SUPPORT#meaning", support["retrieval_evidence"]["source_anchor"])

    def test_context_bridge_rejects_wrong_namespace_or_generation(self):
        snapshot, result = self._result()
        with self.assertRaisesRegex(ValidationError, "authorized namespace and generation"):
            build_task_briefing(
                snapshot, "TASK-P3", revision_sha256="b" * 64,
                retrieval_result=result, retrieval_namespace=NAMESPACE,
                retrieval_generation_id="old-generation",
            )


if __name__ == "__main__":
    unittest.main()
