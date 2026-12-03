"""Combine bounded advisory queries while all partition leases remain held."""

import math
import time

from .errors import AuthorityError, ValidationError
from .host_index import _FencedRetriever
from .retrieval import RetrievalRequestV1


class PartitionedAdvisoryRetriever:
    """Search preconfigured partitions with one unqualified local model."""

    def __init__(self, entries, client):
        if not isinstance(entries, tuple) or not 1 <= len(entries) <= 32:
            raise ValidationError("Partition retrieval needs one to 32 configured partitions.")
        ids = []
        for retriever, index in entries:
            if (not isinstance(retriever, _FencedRetriever) or index is None
                    or not isinstance(getattr(retriever, "partition_sha256", None), str)
                    or len(retriever.partition_sha256) != 64):
                raise ValidationError("Each partition needs a fenced retriever and advisory index.")
            ids.append(retriever.partition_sha256)
        if len(set(ids)) != len(ids):
            raise ValidationError("Partition identities must be unique.")
        self.entries = tuple(sorted(entries, key=lambda entry: entry[0].partition_sha256))
        self.client = client
        first = self.entries[0][0]
        self.namespace, self.profile = first.query.namespace, first.inner.profile
        if (getattr(getattr(client, "profile", None), "sha256", None) != self.profile.sha256
                or any(entry.query.namespace != self.namespace or entry.inner.profile.sha256 != self.profile.sha256
                       for entry, _ in self.entries)):
            raise AuthorityError("Partitions must share one namespace and retrieval profile.")

    def search(self, *, namespace, query, query_kind, limit):
        if namespace != self.namespace:
            raise AuthorityError("The partition query does not match its configured namespace.")
        if type(limit) is not int or not 1 <= limit <= self.profile.max_result_count:
            raise ValidationError("The partition query result limit is invalid.")
        deadline = time.monotonic() + self.profile.timeout_ms / 1000
        active, results = [], []

        def check_active():
            if time.monotonic() >= deadline:
                raise TimeoutError("The partition query exceeded its time limit.")
            if not all(check() for check in active):
                raise AuthorityError("A partition query lease is no longer current.")

        def acquire(index):
            check_active()
            if index == len(self.entries):
                requests = []
                for retriever, advisory in self.entries:
                    check_active()
                    request = RetrievalRequestV1(namespace, retriever.query.generation_id, query, query_kind, limit=limit)
                    permit = retriever.inner.authorizer.authorize(request)
                    if (permit.namespace != namespace or permit.generation_id != request.generation_id
                            or "dense" not in permit.allowed_modes
                            or permit.expires_at_monotonic <= retriever.inner.clock()):
                        raise AuthorityError("A partition does not authorize the semantic query.")
                    requests.append(request)
                remaining = int((deadline - time.monotonic()) * 1000)
                if remaining < 1:
                    raise TimeoutError("The partition query exceeded its time limit.")
                prefix = self.profile.code_query_prefix if query_kind == "code" else self.profile.document_query_prefix
                vectors = self.client.embed_batch([query], prefix=prefix, max_tokens=self.profile.max_query_tokens,
                    timeout_ms=remaining, cancellation=lambda: time.monotonic() >= deadline or not all(c() for c in active))
                if len(vectors) != 1:
                    raise ValidationError("The local server returned an invalid query vector count.")
                for (retriever, advisory), request in zip(self.entries, requests):
                    check_active()
                    result = retriever._search_user_managed(request, self.client, advisory,
                        lambda: time.monotonic() < deadline and all(c() for c in active),
                        query_vector=vectors[0], include_source=True)
                    results.append((retriever.partition_sha256, request.generation_id, result))
                check_active()
                return self._merge(results, limit)
            retriever, advisory = self.entries[index]
            request = RetrievalRequestV1(namespace, retriever.query.generation_id, query, query_kind, limit=limit)
            def next_partition(current):
                active.append(current)
                try:
                    return acquire(index + 1)
                finally:
                    active.pop()
            return retriever._under_lease(request, next_partition, extra_dependencies=(advisory.build_receipt,))

        result = acquire(0)
        if time.monotonic() >= deadline:
            raise TimeoutError("The partition query exceeded its time limit before delivery.")
        return result

    def _merge(self, results, limit):
        hits, truncated = {}, False
        partitions = []
        for partition, generation, result in results:
            if (result.get("qualification") != "unsandboxed_unqualified" or result.get("evidence_eligible") is not False
                    or result.get("profile_sha256") != self.profile.sha256
                    or result.get("generation_id") != generation
                    or result.get("repository_partition_sha256") != partition
                    or result.get("repository_complete") is not False):
                raise AuthorityError("A partition returned mismatched advisory evidence.")
            partitions.append({"partition_sha256": partition, "generation_id": generation,
                               "candidate_scope": result["candidate_scope"]})
            truncated = truncated or result["truncated"]
            for hit in result["hits"]:
                score = hit.get("score")
                if (not isinstance(score, (int, float)) or isinstance(score, bool) or not math.isfinite(score)
                        or not isinstance(hit.get("source_anchor"), str)
                        or not isinstance(hit.get("source_revision"), str)
                        or not isinstance(hit.get("source_authority"), str)
                        or not isinstance(hit.get("record_ref"), dict)):
                    raise ValidationError("A partition returned an invalid score or source identity.")
                previous = hits.get(hit["record_id"])
                if previous is not None and (previous["record_revision"] != hit["record_revision"]
                        or previous["content_sha256"] != hit["content_sha256"]
                        or any(previous[name] != hit[name] for name in
                               ("source_anchor", "source_revision", "source_authority", "record_ref"))
                        or abs(previous["score"] - score) > 1e-6):
                    raise AuthorityError("Partitions returned conflicting versions of a source.")
                if previous is not None and previous["text"] != hit["text"]:
                    shorter, longer = sorted((previous, hit), key=lambda value: len(value["text"]))
                    if not shorter.get("text_truncated") or not longer["text"].startswith(shorter["text"]):
                        raise AuthorityError("Partitions returned conflicting text for a source.")
                    hits[hit["record_id"]] = {**longer, "score": max(previous["score"], score)}
                elif previous is None or score > previous["score"]:
                    hits[hit["record_id"]] = hit
        ordered = sorted(hits.values(), key=lambda item: (-item["score"], item["record_id"]))
        budget, selected = self.profile.max_result_chars, []
        if len(ordered) > limit:
            truncated = True
        for hit in ordered[:limit]:
            if len(hit["text"]) > budget:
                truncated = True
                break
            selected.append(hit)
            budget -= len(hit["text"])
        return {"qualification": "unsandboxed_unqualified", "evidence_eligible": False,
                "profile_sha256": self.profile.sha256, "repository_complete": False,
                "partitions": partitions, "hits": selected, "truncated": truncated}
