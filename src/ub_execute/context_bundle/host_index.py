"""Compose retrieval from exact host receipts and retained repository sources."""

from pathlib import Path
import time
import uuid

from .baseline import RepositoryBaseline
from .contracts import ArtifactReference
from .errors import AuthorityError, ValidationError
from .history import RuntimeHistory
from .identity import (CanonicalRecord, ClassificationContext, RawSourceIdentity, RecordRef,
                       canonical_json, context_identity_sha256, json_value, sha256_bytes)
from .index_sources import (IndexSourceBudget, RepositoryIndexSourceLoader, repository_chunking_policy_sha256,
                            repository_partition_sha256)
from .local_retrieval_authority import LocalIndexBuildAuthority, LocalProfileAdmission, LocalSourceReadPolicy, index_dependency_digest
from .retrieval import AuthorizedIndexBuilder, HybridContextRetriever, SQLiteRetrievalIndex
from .storage import ProfileArtifactBudgetV1


class _ProfiledAuthorizer:
    def __init__(self, query_authorizer, admission, profile):
        self.query_authorizer, self.admission, self.profile = query_authorizer, admission, profile

    def authorize(self, request):
        self.admission.require_admitted(self.profile, request.generation_id)
        return self.query_authorizer.authorize(request)


class _FencedRetriever(HybridContextRetriever):
    def __init__(self, inner, query, source_policy, provider):
        self.inner, self.query, self.source_policy, self.provider = inner, query, source_policy, provider

    def search(self, request, *, cancellation=lambda: False):
        return self._under_lease(request, lambda _current: self.inner.search(request, cancellation=cancellation))

    def search_user_managed(self, request, client, advisory_index=None):
        dependencies = () if advisory_index is None else (advisory_index.build_receipt,)
        return self._under_lease(request, lambda current: self._search_user_managed(request, client, advisory_index, current),
                                 extra_dependencies=dependencies)

    def _search_user_managed(self, request, client, advisory_index=None, lease_is_current=lambda: False,
                             query_vector=None, include_source=False):
        profile = self.inner.profile
        permit = self.inner.authorizer.authorize(request)
        if (permit.namespace != request.namespace or permit.generation_id != request.generation_id
                or permit.expires_at_monotonic <= self.inner.clock() or "dense" not in permit.allowed_modes):
            raise AuthorityError("The query capability does not allow semantic retrieval.")
        if len(request.query) > profile.max_query_chars or request.limit > profile.max_result_count:
            raise ValidationError("The query exceeds the profile limits.")
        snapshot = self.inner.index.search_snapshot(request, permit.allowed_modes,
            min(profile.max_candidate_records, permit.max_candidates))
        if ((advisory_index is None and not snapshot.complete) or snapshot.namespace != request.namespace
                or snapshot.generation_id != request.generation_id or snapshot.profile_sha256 != profile.sha256
                or snapshot.lexical_policy_id != profile.lexical_policy_id
                or len(snapshot.records) > min(profile.max_candidate_records, permit.max_candidates)):
            raise AuthorityError("The authorized index snapshot is incomplete or mismatched.")
        records = snapshot.records
        def current(values):
            batch_check = getattr(self.inner, "sources_are_current", None)
            return (batch_check(values) if callable(batch_check)
                    else all(self.inner.source_is_current(record) for record in values))
        for record in records:
            if (record.namespace != request.namespace or record.generation_id != request.generation_id
                    or record.profile_sha256 != profile.sha256 or len(record.text) > profile.max_document_chars):
                raise AuthorityError("An index source is stale or no longer authorized.")
        if not current(records):
            raise AuthorityError("An index source is stale or no longer authorized.")
        deadline = time.monotonic() + profile.timeout_ms / 1000
        def cancelled():
            return time.monotonic() >= deadline or not lease_is_current()
        def remaining():
            if not lease_is_current():
                raise AuthorityError("The query lease is not current.")
            milliseconds = int((deadline - time.monotonic()) * 1000)
            if milliseconds < 1:
                raise TimeoutError("The user-managed retrieval exceeded its time limit.")
            return milliseconds
        vectors = []
        if advisory_index is not None:
            vectors = advisory_index.vectors_for(request, profile, client.wire_model_id, records)
        for start in range(0, len(records) if advisory_index is None else 0, profile.max_batch):
            batch = records[start:start + profile.max_batch]
            if not current(batch):
                raise AuthorityError("An index source is stale or no longer authorized.")
            vectors.extend(client.embed_batch([record.text for record in batch],
                prefix=profile.document_prefix, max_tokens=profile.max_query_tokens,
                timeout_ms=remaining(), cancellation=cancelled))
        prefix = profile.code_query_prefix if request.query_kind == "code" else profile.document_query_prefix
        if query_vector is None:
            query_vector = client.embed_batch([request.query], prefix=prefix, max_tokens=profile.max_query_tokens,
                timeout_ms=remaining(), cancellation=cancelled)[0]
        else:
            from .retrieval import _unit_vector
            query_vector = _unit_vector(query_vector, profile.dimension)
        permit = self.inner.authorizer.authorize(request)
        if (permit.namespace != request.namespace or permit.generation_id != request.generation_id
                or "dense" not in permit.allowed_modes or permit.expires_at_monotonic <= self.inner.clock()):
            raise AuthorityError("The query capability no longer allows semantic retrieval.")
        if not current(records):
            raise AuthorityError("An index source is stale or no longer authorized.")
        remaining()
        ranked = sorted(zip(records, vectors), key=lambda pair: (
            -sum(a * b for a, b in zip(pair[1], query_vector)), pair[0].ref.id))
        hits, budget = [], profile.max_result_chars
        truncated = len(ranked) > request.limit
        for record, vector in ranked[:request.limit]:
            if budget <= 0:
                truncated = True
                break
            text = record.text[:budget]
            text_truncated = len(text) != len(record.text)
            truncated = truncated or text_truncated
            budget -= len(text)
            hit = {"record_id": record.ref.id, "record_revision": record.ref.revision,
                         "content_sha256": record.content_sha256, "text": text,
                         "returned_text_sha256": sha256_bytes(text.encode("utf-8")),
                         "text_truncated": text_truncated,
                         "score": sum(a * b for a, b in zip(vector, query_vector))}
            if include_source:
                hit.update(source_anchor=record.source_anchor, source_revision=record.source_revision,
                           source_authority=record.authority, record_ref=record.ref.to_mapping())
            hits.append(hit)
        result = {"qualification": "unsandboxed_unqualified", "evidence_eligible": False,
                "generation_id": request.generation_id, "profile_sha256": profile.sha256, "hits": hits,
                "truncated": truncated,
                "candidate_scope": "complete" if snapshot.complete else "bounded_candidates"}
        partition = getattr(self, "partition_sha256", None)
        if partition is not None:
            result.update(repository_partition_sha256=partition, repository_complete=False)
        return result

    def _under_lease(self, request, action, *, extra_dependencies=()):
        dependencies = list(self.source_policy.dependency_receipts()) + list(extra_dependencies)
        dependencies += [self.query.receipt, *self.provider.profile_artifact_receipts.values()]
        by_id = {}
        for receipt in dependencies:
            receipt_id = receipt.get("receipt_id")
            if not isinstance(receipt_id, str) or not receipt_id or receipt_id in by_id:
                raise AuthorityError("Query dependencies need unique host receipt identities.")
            by_id[receipt_id] = receipt
        dependencies = [by_id[key] for key in sorted(by_id)]
        digest = index_dependency_digest(dependencies)
        target = {**json_value(self.query.receipt["target"]), "action": "retrieval_query_read",
                  "dependency_receipts_sha256": digest}
        operation_id = "context-query:" + uuid.uuid4().hex
        operation_sha = sha256_bytes(b"spec-relay/query-operation/v1\0" + canonical_json({
            "namespace": request.namespace.__dict__, "generation_id": request.generation_id,
            "query": request.query, "query_kind": request.query_kind, "exact_terms": list(request.exact_terms),
            "limit": request.limit, "require_semantic": request.require_semantic,
            "dependency_receipts_sha256": digest, "operation_id": operation_id,
        }))
        receipt = self.provider.issue_authority_receipt(target, operation_id=operation_id, operation_sha256=operation_sha)
        lease = self.provider.acquire_index_lease(receipt, {**target, "operation_sha256": operation_sha},
                                                  operation_id=operation_id, dependencies=dependencies)
        try:
            if (lease.get("operation_kind") != "retrieval_query_read"
                    or lease.get("operation_id") != operation_id or lease.get("receipt_id") != receipt.get("receipt_id")
                    or lease.get("operation_sha256") != operation_sha or lease.get("dependency_receipts_sha256") != digest
                    or lease.get("target_sha256") != context_identity_sha256("authority_target", target)
                    or not self.provider.check_operation_lease(lease)):
                raise AuthorityError("The host did not hold the exact query lease.")
            def current():
                try:
                    return self.provider.check_operation_lease(lease) is True
                except Exception:
                    return False
            result = action(current)
            if not self.provider.check_operation_lease(lease):
                raise AuthorityError("The query lease expired before result delivery.")
            return result
        finally:
            self.provider.release_operation_lease(lease, status="released", event_sha256=None)


def _closed(value, fields):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ValidationError("Host source configuration must use the exact required fields.")
    return value


def _classification(value):
    fields = {"raw_source_artifacts", "target_snapshot_sha256", "check_catalog_sha256", "proposed_changes",
              "preparatory_parent_revision", "preparatory_state_head_sha256"}
    _closed(value, fields)
    if not isinstance(value["raw_source_artifacts"], list):
        raise ValidationError("Host classification sources must use an array.")
    raw = []
    for source in value["raw_source_artifacts"]:
        _closed(source, {"source_ref", "raw_sha256", "media_type", "byte_length"})
        raw.append(RawSourceIdentity(RecordRef.from_value(source["source_ref"]), source["raw_sha256"],
                                     source["media_type"], source["byte_length"]))
    return ClassificationContext(tuple(raw), value["target_snapshot_sha256"], value["check_catalog_sha256"],
        value["proposed_changes"], value["preparatory_parent_revision"], value["preparatory_state_head_sha256"])


def _partition_plan(config):
    external = config.get("repository_partition_plan_file")
    if external is None:
        return config.get("repository_partition_plan")
    if "repository_partition_plan" in config or not isinstance(external, dict) or set(external) != {"path", "sha256"}:
        raise ValidationError("Select one exact repository partition plan source.")
    from .host_config import _pinned
    from .identity import _parse_json_strict_with_limit
    limit = 8 * 1024 * 1024
    return _parse_json_strict_with_limit(_pinned(external["path"], external["sha256"], limit, private=True), limit)


def _configured_baseline(value):
    baseline = _closed(value, {"record", "manifest", "repository_root", "object_format", "head_commit",
                               "tree_sha256", "entry_count", "excluded", "unsupported_capabilities"})
    record = _closed(baseline["record"], {"id", "revision", "kind", "schema_version", "body", "content_sha256"})
    canonical = CanonicalRecord(record["id"], record["revision"], record["kind"], record["schema_version"], record["body"])
    if canonical.content_sha256 != record["content_sha256"] or canonical.kind != "repository_baseline":
        raise AuthorityError("The configured baseline does not match its exact record identity.")
    manifest = ArtifactReference(**_closed(baseline["manifest"], {"digest", "media_type", "byte_length"}))
    if (type(baseline["entry_count"]) is not int or baseline["entry_count"] < 0
            or not isinstance(baseline["excluded"], list) or not isinstance(baseline["unsupported_capabilities"], list)):
        raise ValidationError("The configured baseline inventory is invalid.")
    return RepositoryBaseline(canonical, manifest, baseline["repository_root"], baseline["object_format"],
        baseline["head_commit"], baseline["tree_sha256"], baseline["entry_count"], tuple(baseline["excluded"]),
        tuple(baseline["unsupported_capabilities"]))


def compose_source_retrieval(runtime, config):
    fields = {"baseline", "artifact_budget", "source_budget", "planning_stream", "history_stream",
              "source_receipts", "approval_receipts", "profile_receipt", "classification_contexts", "policy_sha256"}
    if not isinstance(config, dict) or not fields <= set(config) or set(config) - fields - {"lexical_index_build", "semantic_index_build", "advisory_index_build", "repository_chunk_bytes", "source_sets", "repository_partition_paths", "repository_partition_plan", "repository_partition_plan_file"}:
        raise ValidationError("Host source configuration must use the exact required fields.")
    authorizer, profile = runtime.context_retrieval_authorizer, runtime.context_retrieval_profile
    if authorizer is None or profile is None:
        raise AuthorityError("Source retrieval needs an exact signed query capability.")
    chunk_bytes = config.get("repository_chunk_bytes")
    if chunk_bytes is not None and (repository_chunking_policy_sha256(chunk_bytes) != profile.chunking_policy_sha256
                                    or chunk_bytes > profile.max_document_chars):
        raise AuthorityError("Repository chunks must match the admitted retrieval profile.")
    partition_paths = config.get("repository_partition_paths")
    if partition_paths is not None and not isinstance(partition_paths, list):
        raise ValidationError("Repository partition paths must be an array.")
    partition_paths = None if partition_paths is None else tuple(partition_paths)
    baseline = _configured_baseline(config["baseline"])
    budget = ProfileArtifactBudgetV1(**config["artifact_budget"])
    source_budget = IndexSourceBudget(**config["source_budget"])
    contexts = config["classification_contexts"]
    if not isinstance(contexts, dict):
        raise ValidationError("Host classification contexts must be an object.")
    verifier = runtime._context_planning_store()
    runtime.context_planning_validation_inputs.update({
        "authority_index": verifier.load_verified_authority_index(policy_sha256=config["policy_sha256"]),
        "classification_contexts": {key: _classification(value) for key, value in contexts.items()},
        "artifact_store": verifier._store,
    })
    source_policy = LocalSourceReadPolicy(runtime.context_authority_provider, config["source_receipts"],
                                          approval_receipts=config["approval_receipts"],
                                          source_sets=config.get("source_sets"))
    admission = LocalProfileAdmission(runtime.context_authority_provider, config["profile_receipt"])
    if admission.receipt not in source_policy.approval_receipts:
        raise AuthorityError("Source retrieval must fence the exact profile admission receipt.")
    admission.require_admitted(profile, authorizer.generation_id)
    loader = RepositoryIndexSourceLoader(namespace=authorizer.namespace, store=verifier._store, baseline=baseline,
        artifact_reader=verifier, artifact_budget=budget, planning_verifier=verifier,
        planning_stream=config["planning_stream"], planning_validation_inputs=runtime.context_planning_validation_inputs,
        runtime_history=RuntimeHistory(verifier._store, config["history_stream"]),
        source_budget=source_budget, source_policy=source_policy, repository_chunk_bytes=chunk_bytes,
        repository_partition_paths=partition_paths, repository_partition_plan=_partition_plan(config))
    partition_sha = None if partition_paths is None else repository_partition_sha256(
        baseline.baseline_sha256, profile.chunking_policy_sha256, partition_paths)
    index_name = "context-retrieval.sqlite3" if partition_sha is None else f"context-retrieval-{partition_sha}.sqlite3"
    index = SQLiteRetrievalIndex(Path(runtime.store.root) / index_name)
    runtime.context_retrieval_admission = admission
    runtime.context_retrieval_source_is_current = loader.source_is_current
    retriever = HybridContextRetriever(profile=profile,
        authorizer=_ProfiledAuthorizer(authorizer, admission, profile), index=index,
        embedder=runtime.context_retrieval_embedder, admission=admission, source_is_current=loader.source_is_current)
    retriever.sources_are_current = loader.sources_are_current
    runtime.context_retriever = _FencedRetriever(retriever, authorizer, source_policy, runtime.context_authority_provider)
    runtime.context_retriever.partition_sha256 = partition_sha
    runtime._context_retriever_composed = True
    advisory_build = config.get("advisory_index_build")
    if advisory_build is not None:
        from .advisory_index import AdvisoryIndexAuthority, AdvisoryIndexBuilder, AdvisorySQLiteIndex
        _closed(advisory_build, {"receipt", "lock_directory"})
        client = getattr(runtime, "context_user_managed_mlx", None)
        if client is None:
            raise AuthorityError("Advisory indexing needs the user-managed server.")
        advisory_name = "context-advisory.sqlite3" if partition_sha is None else f"context-advisory-{partition_sha}.sqlite3"
        advisory_index = AdvisorySQLiteIndex(Path(runtime.store.root) / advisory_name)
        advisory_index.build_receipt = advisory_build["receipt"]
        authority = AdvisoryIndexAuthority(runtime.context_authority_provider, advisory_index, source_policy,
            advisory_build["receipt"], advisory_build["lock_directory"],
            source_generation_id=authorizer.generation_id, wire_model_id=client.wire_model_id)
        runtime.context_advisory_index = advisory_index
        runtime.context_advisory_index_builder = AdvisoryIndexBuilder(profile=profile, client=client,
            admission=admission, loader=loader, authority=authority, source_index=index,
            source_generation_id=authorizer.generation_id)
    lexical_build, semantic_build = config.get("lexical_index_build"), config.get("semantic_index_build")
    if lexical_build is not None and semantic_build is not None:
        raise ValidationError("Select one index build mode.")
    build = lexical_build if lexical_build is not None else semantic_build
    if build is not None:
        _closed(build, {"receipt", "lock_directory"})
        lexical_only = lexical_build is not None
        if not lexical_only and runtime.context_retrieval_embedder is None:
            raise AuthorityError("Semantic indexing needs an admitted native engine.")
        authority = LocalIndexBuildAuthority(runtime.context_authority_provider, index, source_policy,
                                             build["receipt"], build["lock_directory"], lexical_only=lexical_only)
        runtime.context_index_builder = AuthorizedIndexBuilder(profile=profile,
            embedder=None if lexical_only else runtime.context_retrieval_embedder, admission=admission,
            input_authority=loader, writer=index, source_loader=loader, build_authorizer=authority, lexical_only=lexical_only)
    return runtime
