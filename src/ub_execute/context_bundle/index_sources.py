"""Host composition for baseline, frozen-plan, and runtime-history indexing."""

from dataclasses import dataclass
from pathlib import Path
import uuid

from .authority import AuthorityVerifier
from .baseline import (RepositoryBaseline, RepositoryBaselinePartition, read_repository_baseline,
                       read_repository_baseline_partition)
from .errors import AuthorityError, ValidationError
from .history import RuntimeHistory
from .identity import CanonicalRecord, canonical_json, context_identity_sha256, json_value, sha256_bytes
from .planning import (PlanningEventStore, _PlanningReplayState, _make_planning_state,
                       _planning_replay_transition, _replay_planning_freeze, _replay_planning_update,
                       reconstruct_planning_snapshot)
from .retrieval import (AuthorizedIndexBuilder, HybridContextRetriever, IndexInputV1,
                        RetrievalNamespaceV1, RetrievalProfileV1, SQLiteRetrievalIndex)
from .storage import BundleStore, ProfileArtifactBudgetV1


def baseline_file_record(baseline_sha256, entry):
    """Return the exact index identity for one captured regular file."""
    return CanonicalRecord("baseline-file:" + entry.path, 1, "repository_baseline_file", 1, {
        "baseline_sha256": baseline_sha256, "path": entry.path,
        "raw_sha256": entry.raw_sha256, "byte_length": entry.byte_length, "mode": entry.mode,
    })


def repository_chunking_policy_sha256(max_bytes):
    """Bind byte-based UTF-8 chunks to an explicit retrieval profile."""
    if type(max_bytes) is not int or not 4 <= max_bytes <= 12000:
        raise ValidationError("Repository chunk size must be between 4 and 12000 bytes.")
    return sha256_bytes(b"spec-relay/repository-chunking-policy/v1\0" + canonical_json({
        "version": 1, "encoding": "utf-8", "max_bytes": max_bytes,
        "boundary": "complete-codepoint", "overlap": 0,
    }))


def repository_partition_sha256(baseline_sha256, chunking_policy_sha256, paths):
    """Bind a partition to the exact baseline, chunk policy, and selected paths."""
    if (any(not isinstance(value, str) or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)
            for value in (baseline_sha256, chunking_policy_sha256))
            or not isinstance(paths, tuple) or not paths or len(paths) > 4096
            or any(not isinstance(path, str) or not path for path in paths)
            or list(paths) != sorted(set(paths))):
        raise ValidationError("Repository partitions need exact identities and unique sorted paths.")
    from .baseline import _validate_repo_path
    for path in paths:
        _validate_repo_path(path)
    return sha256_bytes(b"spec-relay/repository-partition/v1\0" + canonical_json({
        "baseline_sha256": baseline_sha256, "chunking_policy_sha256": chunking_policy_sha256,
        "paths": list(paths),
    }))


def repository_file_chunks(namespace, baseline_sha256, entry, raw, max_bytes):
    """Derive distinct, content-bound sources from one captured file."""
    policy = repository_chunking_policy_sha256(max_bytes)
    if not isinstance(raw, bytes) or sha256_bytes(raw) != entry.raw_sha256 or len(raw) != entry.byte_length:
        raise AuthorityError("Captured baseline bytes differ from the exact source identity.")
    raw.decode("utf-8", errors="strict")
    parent = baseline_file_record(baseline_sha256, entry).reference()
    offset = 0
    while offset < len(raw):
        end = min(offset + max_bytes, len(raw))
        while end < len(raw) and raw[end] & 0xC0 == 0x80:
            end -= 1
        if end <= offset:
            raise ValidationError("The chunk size cannot hold one UTF-8 character.")
        part = raw[offset:end]
        body = {"parent_ref": parent.to_mapping(), "policy_sha256": policy,
                "start_byte": offset, "end_byte": end, "text_sha256": sha256_bytes(part)}
        chunk_id = "baseline-chunk:" + sha256_bytes(canonical_json(body))
        ref = CanonicalRecord(chunk_id, 1, "repository_file_chunk", 1, body).reference()
        yield IndexInputV1(namespace, ref, baseline_sha256, "historical",
                           "captured_repository_baseline", f"{entry.path}@bytes:{offset}-{end}",
                           part.decode("utf-8"), (entry.path,))
        offset = end


def history_event_record(event):
    """Return the exact index identity for one verified runtime event."""
    return CanonicalRecord(f"runtime-event:{event.stream}:{event.revision}", 1, "runtime_history_event", 1, {
        "stream": event.stream, "event_revision": event.revision, "event_type": event.event_type,
        "event_sha256": event.event_sha256, "parent_sha256": event.parent_sha256,
        "payload": json_value(event.payload),
    })


def _record_text(record):
    return canonical_json({"id": record.id, "revision": record.revision, "kind": record.kind,
                           "schema_version": record.schema_version, "body": record.body}).decode("utf-8")


@dataclass(frozen=True)
class IndexSourceBudget:
    max_history_records: int = 1024
    max_history_pages: int = 64
    max_history_bytes: int = 8 * 1024 * 1024
    max_sources: int = 256
    max_source_bytes: int = 2 * 1024 * 1024

    def __post_init__(self):
        if (type(self.max_history_records) is not int or not 1 <= self.max_history_records <= 4096
                or type(self.max_history_pages) is not int or not 1 <= self.max_history_pages <= 256
                or type(self.max_history_bytes) is not int or not 1024 <= self.max_history_bytes <= 64 * 1024 * 1024
                or type(self.max_sources) is not int or not 1 <= self.max_sources <= 4096
                or type(self.max_source_bytes) is not int or not 1024 <= self.max_source_bytes <= 64 * 1024 * 1024):
            raise ValidationError("Index source traversal needs finite host limits.")


@dataclass(frozen=True)
class RepositoryPartitionPlan:
    paths: tuple[str, ...]
    byte_count: int
    max_chunks: int


def plan_repository_partitions(inventory, *, chunk_bytes, max_sources, max_bytes,
                               reserved_sources=0, reserved_bytes=0):
    """Partition a verified inventory under explicit per-index resource limits."""
    repository_chunking_policy_sha256(chunk_bytes)
    if (not isinstance(inventory, RepositoryBaselinePartition) or inventory.selected_paths
            or type(max_sources) is not int or not 1 <= max_sources <= 4096
            or type(max_bytes) is not int or not 1 <= max_bytes <= 64 * 1024 * 1024
            or type(reserved_sources) is not int or not 0 <= reserved_sources < max_sources
            or type(reserved_bytes) is not int or not 0 <= reserved_bytes < max_bytes):
        raise ValidationError("Partition planning needs a verified inventory and bounded budgets.")
    sources_limit, bytes_limit = max_sources - reserved_sources, max_bytes - reserved_bytes
    result, paths, total_bytes, total_chunks = [], [], 0, 0
    def flush():
        nonlocal paths, total_bytes, total_chunks
        if paths:
            result.append(RepositoryPartitionPlan(tuple(paths), total_bytes, total_chunks))
            paths, total_bytes, total_chunks = [], 0, 0
    for path, entry in sorted(inventory.entries.items()):
        if entry.kind != "file":
            continue
        size = entry.byte_length
        # A UTF-8 boundary can leave at most three bytes unused per chunk.
        upper = (size + chunk_bytes - 4) // (chunk_bytes - 3)
        if size > bytes_limit or upper > sources_limit:
            raise ValidationError("A captured file exceeds the per-partition resource limits.")
        if paths and (len(paths) == 4096 or total_bytes + size > bytes_limit
                      or total_chunks + upper > sources_limit):
            flush()
        paths.append(path)
        total_bytes += size
        total_chunks += upper
    flush()
    return tuple(result)


def verify_repository_partition_plan(inventory, plans, *, chunk_bytes, max_sources, max_bytes,
                                     reserved_sources=0, reserved_bytes=0):
    """Check the exact deterministic plan without claiming that indexes exist."""
    expected = plan_repository_partitions(inventory, chunk_bytes=chunk_bytes, max_sources=max_sources,
        max_bytes=max_bytes, reserved_sources=reserved_sources, reserved_bytes=reserved_bytes)
    if not isinstance(plans, tuple) or plans != expected:
        raise AuthorityError("The partition plan does not match the verified baseline inventory.")
    return expected


def _traverse_head(history, *, max_records, max_pages, max_bytes):
    head = history.store.read_head(history.stream)
    if head is None:
        raise AuthorityError("The source history has no retained head.")
    traversal = history.traverse(target_sha256=head.digest, max_records=max_records,
                                 max_pages=max_pages, max_bytes=max_bytes)
    if traversal.head is None or traversal.head.digest != head.digest:
        raise AuthorityError("The source history changed during traversal.")
    return traversal


class RepositoryIndexSourceLoader:
    """Read source content only from verified snapshots and authenticated plan history.

    The host supplies an exact namespace, store, source policy, and artifact
    reader. The index lease must fence changes to these host decisions.
    """

    def __init__(self, *, namespace, store, baseline, artifact_reader, artifact_budget,
                 planning_verifier, planning_stream, planning_validation_inputs,
                 runtime_history, source_budget, source_policy, repository_chunk_bytes=None,
                 repository_partition_paths=None, repository_partition_plan=None):
        if (not isinstance(namespace, RetrievalNamespaceV1) or not isinstance(store, BundleStore)
                or not isinstance(baseline, RepositoryBaseline)
                or not isinstance(artifact_budget, ProfileArtifactBudgetV1)
                or not isinstance(runtime_history, RuntimeHistory) or runtime_history.store is not store
                or not isinstance(planning_verifier, AuthorityVerifier)
                or not isinstance(source_budget, IndexSourceBudget)
                or not callable(getattr(artifact_reader, "read_profile_artifact", None))
                or not callable(getattr(source_policy, "require_indexable", None))
                or not callable(getattr(source_policy, "require_source_view", None))):
            raise ValidationError("Index source loading needs trusted stores, budgets, and source policy.")
        if planning_verifier._store is not store:
            raise ValidationError("Plan and runtime history must use the same source store.")
        if artifact_budget.byte_ceiling > source_budget.max_source_bytes:
            raise ValidationError("Baseline read budget exceeds the index source byte limit.")
        if repository_chunk_bytes is not None:
            repository_chunking_policy_sha256(repository_chunk_bytes)
        if repository_partition_paths is not None:
            if (repository_chunk_bytes is None or not isinstance(repository_partition_paths, tuple)
                    or not repository_partition_paths or len(repository_partition_paths) > source_budget.max_sources
                    or any(not isinstance(path, str) for path in repository_partition_paths)
                    or list(repository_partition_paths) != sorted(set(repository_partition_paths))):
                raise ValidationError("Repository partitions need bounded sorted paths and an explicit chunk policy.")
        self.repository_chunk_bytes = repository_chunk_bytes
        self.repository_partition_paths = repository_partition_paths
        if repository_partition_plan is not None:
            if (repository_partition_paths is None or not isinstance(repository_partition_plan, dict)
                    or set(repository_partition_plan) != {"partitions", "reserved_sources", "reserved_bytes"}
                    or not isinstance(repository_partition_plan["partitions"], list)
                    or len(repository_partition_plan["partitions"]) > 4096):
                raise ValidationError("A partition plan needs selected paths and bounded plan fields.")
            plans = []
            for item in repository_partition_plan["partitions"]:
                if (not isinstance(item, dict) or set(item) != {"paths", "byte_count", "max_chunks"}
                        or not isinstance(item["paths"], list) or len(item["paths"]) > 4096
                        or any(not isinstance(path, str) for path in item["paths"])
                        or type(item["byte_count"]) is not int or type(item["max_chunks"]) is not int):
                    raise ValidationError("A partition plan contains invalid entries.")
                plans.append(RepositoryPartitionPlan(tuple(item["paths"]), item["byte_count"], item["max_chunks"]))
            self.repository_partition_plan = (tuple(plans), repository_partition_plan["reserved_sources"],
                                              repository_partition_plan["reserved_bytes"])
        else:
            self.repository_partition_plan = None
        self.namespace, self.store, self.baseline = namespace, store, baseline
        self.artifact_reader, self.artifact_budget = artifact_reader, artifact_budget
        self.planning = PlanningEventStore(planning_verifier, planning_stream)
        self.validation_inputs = dict(planning_validation_inputs)
        self.runtime_history, self.source_budget, self.source_policy = runtime_history, source_budget, source_policy

    def _verified_inputs(self):
        namespace, baseline = self.namespace, self.baseline
        # The current baseline reader loads all captured files. The host must
        # authorize the complete view before this adapter reads any content.
        if self.source_policy.require_source_view(namespace, baseline.record.reference(),
                                                  self.planning.stream, self.runtime_history.stream) is not True:
            raise AuthorityError("The host did not authorize the complete source view.")
        if baseline.baseline_sha256 != namespace.baseline_sha256:
            raise AuthorityError("The index namespace does not match the captured baseline.")
        baseline_history = _traverse_head(RuntimeHistory(self.store, "repository-baseline:" + baseline.record.id),
            max_records=64, max_pages=4, max_bytes=1024 * 1024)
        manifest = {"digest": baseline.manifest.digest, "media_type": baseline.manifest.media_type,
                    "byte_length": baseline.manifest.byte_length}
        if (json_value(baseline.record.body).get("manifest") != manifest
                or not any(event.event_type == "repository_baseline_captured"
                    and event.payload.get("baseline_sha256") == baseline.baseline_sha256
                    and event.payload.get("manifest_artifact") == manifest
                    for event in baseline_history.events)):
            raise AuthorityError("The baseline record and manifest lack exact retained lineage.")
        partition = getattr(self, "repository_partition_paths", None)
        if partition is None and baseline.entry_count > self.source_budget.max_sources:
            raise ValidationError("Baseline inventory exceeds the index source limit.")
        if partition is None:
            snapshot = read_repository_baseline(self.store, self.artifact_reader, baseline.manifest,
                self.artifact_budget, operation_id="index-read:" + uuid.uuid4().hex)
        else:
            snapshot = read_repository_baseline_partition(self.store, self.artifact_reader, baseline.manifest,
                self.artifact_budget, operation_id="index-read:" + uuid.uuid4().hex, selected_paths=partition)
        partition_plan = getattr(self, "repository_partition_plan", None)
        if partition_plan is not None:
            plans, reserved_sources, reserved_bytes = partition_plan
            inventory = RepositoryBaselinePartition(snapshot.manifest, snapshot.entries, {}, ())
            verify_repository_partition_plan(inventory, plans, chunk_bytes=self.repository_chunk_bytes,
                max_sources=self.source_budget.max_sources, max_bytes=self.source_budget.max_source_bytes,
                reserved_sources=reserved_sources, reserved_bytes=reserved_bytes)
            if partition not in {plan.paths for plan in plans}:
                raise AuthorityError("The selected partition is not in the verified partition plan.")
        if (snapshot.manifest.get("tree_sha256") != baseline.record.body.get("tree_sha256")
                or snapshot.manifest.get("head_commit") != baseline.record.body.get("head_commit")):
            raise AuthorityError("The baseline manifest differs from its retained record.")
        plan_history = _traverse_head(RuntimeHistory(self.store, self.planning.stream),
            max_records=self.source_budget.max_history_records, max_pages=self.source_budget.max_history_pages,
            max_bytes=self.source_budget.max_history_bytes)
        transitions = self.store.bounded_authority_transitions(self.planning.stream,
            max_rows=self.source_budget.max_history_records, max_bytes=self.source_budget.max_history_bytes)
        by_event = {item["event_sha256"]: item for item in transitions}
        replay = _PlanningReplayState(self.planning.stream)
        source_payload = None
        for typed_event in plan_history.events:
            event = {"stream": typed_event.stream, "revision": typed_event.revision,
                "event_type": typed_event.event_type, "payload": typed_event.payload,
                "idempotency_key": typed_event.idempotency_key, "event_sha256": typed_event.event_sha256,
                "parent_sha256": typed_event.parent_sha256}
            transition = _planning_replay_transition(event, by_event, self.planning.stream)
            if replay.frozen:
                raise ValidationError("No planning update can follow an authenticated freeze.")
            if event["event_type"] == "planning_freeze":
                _replay_planning_freeze(replay, event, transition)
            else:
                replay.event_ids.append(_replay_planning_update(
                    replay, event, transition, self.planning.EVENT_TYPES, self.store))
                if event["event_type"] == "planning_revision":
                    source_payload = event["payload"]["body"]
        state = _make_planning_state(self.planning.stream, plan_history.head.revision, plan_history.head.digest,
            replay.planning_revision, replay.review_content_sha256, replay.checkpoint,
            tuple(replay.findings.values()), tuple(replay.conflicts),
            context_identity_sha256("review_content", {"events": replay.event_ids}), replay.frozen)
        if not state.frozen or source_payload is None:
            raise AuthorityError("Indexing plan content requires an authenticated frozen plan.")
        plan = reconstruct_planning_snapshot(source_payload, **self.validation_inputs)
        if (plan.revision, plan.review_content_sha256) != (state.planning_revision, state.review_content_sha256):
            raise AuthorityError("The stored source does not match the frozen plan identity.")
        freeze = by_event.get(state.event_head_sha256)
        if callable(getattr(self.source_policy, "require_plan_dependencies", None)):
            if freeze is None:
                raise AuthorityError("Frozen plan approval evidence is unavailable.")
            self.source_policy.require_plan_dependencies(freeze)
        target = freeze.get("target", {}) if freeze else {}
        bundle = target.get("target_record_ref", {})
        if (target.get("action") != "planning_freeze" or bundle.get("id") != namespace.bundle_id
                or bundle.get("content_sha256") != plan.review_content_sha256):
            raise AuthorityError("The index namespace does not match the exact frozen plan.")
        history = _traverse_head(self.runtime_history, max_records=self.source_budget.max_history_records,
            max_pages=self.source_budget.max_history_pages, max_bytes=self.source_budget.max_history_bytes)
        if not history.events or history.events[0].event_type != "runtime_initialized":
            raise AuthorityError("The runtime history has no verified initialization.")
        initial = history.events[0].payload
        if (initial.get("project_id") != namespace.project_id or initial.get("run_id") != namespace.run_id
                or initial.get("baseline_sha256") != namespace.baseline_sha256
                or initial.get("approved_bundle_sha256") != plan.review_content_sha256):
            raise AuthorityError("The runtime initialization does not bind this namespace and frozen plan.")
        if namespace.overlay_sha256 is not None and (
                history.head is None or history.head.digest != namespace.overlay_sha256):
            raise AuthorityError("The runtime history head differs from the pinned overlay.")
        rows = []
        total_bytes = 0
        def add(item):
            nonlocal total_bytes
            total_bytes += len(item.text.encode("utf-8"))
            if len(rows) >= self.source_budget.max_sources or total_bytes > self.source_budget.max_source_bytes:
                raise ValidationError("Index source inventory exceeds the admitted resource limits.")
            rows.append(item)
        for path, entry in sorted(snapshot.entries.items()):
            if entry.kind != "file" or path not in snapshot.raw_artifacts:
                continue
            raw = snapshot.raw_artifacts[path]
            if sha256_bytes(raw) != entry.raw_sha256 or len(raw) != entry.byte_length:
                raise AuthorityError("Captured baseline bytes differ from the exact source identity.")
            try:
                text = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                continue
            if not text:
                continue
            chunk_bytes = getattr(self, "repository_chunk_bytes", None)
            if chunk_bytes is None:
                ref = baseline_file_record(baseline.baseline_sha256, entry).reference()
                add(IndexInputV1(namespace, ref, baseline.baseline_sha256, "historical",
                                 "captured_repository_baseline", path, text, (path,)))
            else:
                for item in repository_file_chunks(namespace, baseline.baseline_sha256, entry, raw, chunk_bytes):
                    add(item)
        for record in plan.records:
            add(IndexInputV1(namespace, record.reference(), plan.review_content_sha256, "accepted",
                                     "authenticated_frozen_plan", record.id, _record_text(record), (record.id,)))
        if namespace.overlay_sha256 is not None:
            for event in history.events:
                record = history_event_record(event)
                add(IndexInputV1(namespace, record.reference(), event.event_sha256, "historical",
                                         "runtime_history", f"{event.stream}:{event.revision}",
                                         _record_text(record), (event.event_type,)))
        return tuple(rows)

    def load_index_inputs(self, request):
        if request.namespace != self.namespace:
            raise AuthorityError("The source loader cannot cross its bound namespace.")
        rows = self._verified_inputs()
        by_ref = {item.ref: item for item in rows}
        if len(by_ref) != len(rows):
            raise ValidationError("Index sources contain duplicate exact record identities.")
        try:
            selected = tuple(by_ref[ref] for ref in request.source_refs)
        except KeyError as exc:
            raise AuthorityError("An index source is absent or differs from its exact identity.") from exc
        self._check_policy(selected)
        return selected

    def _check_policy(self, items):
        batch = getattr(self.source_policy, "require_indexable_batch", None)
        if callable(batch):
            if batch(items) is False:
                raise AuthorityError("The host denied this source.")
        else:
            for item in items:
                if self.source_policy.require_indexable(item) is False:
                    raise AuthorityError("The host denied this source.")

    def require_indexable(self, item):
        self.require_indexable_batch((item,))

    def require_indexable_batch(self, items):
        if any(not isinstance(item, IndexInputV1) or item.namespace != self.namespace for item in items):
            raise AuthorityError("The source belongs to another namespace.")
        self._check_policy(items)
        current = {item.ref: item for item in self._verified_inputs()}
        if any(current.get(item.ref) != item for item in items):
            raise AuthorityError("The exact index source is stale or no longer authorized.")

    def source_is_current(self, record):
        try:
            item = next((candidate for candidate in self._verified_inputs() if candidate.ref == record.ref), None)
            if item is None or item.namespace != record.namespace:
                return False
            if self.source_policy.require_indexable(item) is False:
                return False
            return (item.source_revision == record.source_revision and item.source_state == record.source_state
                    and item.authority == record.authority and item.source_anchor == record.source_anchor
                    and item.exact_keys == record.exact_keys and item.text == record.text
                    and sha256_bytes(item.text.encode("utf-8")) == record.content_sha256)
        except Exception:
            return False

    def sources_are_current(self, records):
        """Check a bounded set against one verified source view."""
        try:
            items = {item.ref: item for item in self._verified_inputs()}
            selected = []
            for record in records:
                item = items.get(record.ref)
                if item is None or item.namespace != record.namespace:
                    return False
                if (item.source_revision != record.source_revision or item.source_state != record.source_state
                        or item.authority != record.authority or item.source_anchor != record.source_anchor
                        or item.exact_keys != record.exact_keys or item.text != record.text
                        or sha256_bytes(item.text.encode("utf-8")) != record.content_sha256):
                    return False
                selected.append(item)
            self._check_policy(selected)
            return True
        except Exception:
            return False


def compose_repository_index(*, state_directory, namespace, store, baseline, artifact_reader,
                             artifact_budget, planning_verifier, planning_stream,
                             planning_validation_inputs, runtime_history, source_budget,
                             source_policy, build_authorizer, profile, embedder,
                             profile_admission, retrieval_authorizer, index=None):
    """Compose concrete repository source adapters with host-provided authority."""
    if not isinstance(profile, RetrievalProfileV1):
        raise ValidationError("Repository indexing needs a typed retrieval profile.")
    loader = RepositoryIndexSourceLoader(namespace=namespace, store=store, baseline=baseline,
        artifact_reader=artifact_reader, artifact_budget=artifact_budget, planning_verifier=planning_verifier,
        planning_stream=planning_stream, planning_validation_inputs=planning_validation_inputs,
        runtime_history=runtime_history, source_budget=source_budget, source_policy=source_policy)
    if index is None:
        index = SQLiteRetrievalIndex(state_directory)
    elif not isinstance(index, SQLiteRetrievalIndex) or index.path.resolve() != Path(state_directory).resolve():
        raise ValidationError("The supplied index must match the configured index path.")
    builder = AuthorizedIndexBuilder(profile=profile, embedder=embedder, admission=profile_admission,
        input_authority=loader, writer=index, source_loader=loader, build_authorizer=build_authorizer)
    retriever = HybridContextRetriever(profile=profile, authorizer=retrieval_authorizer, index=index,
        embedder=embedder, admission=profile_admission, source_is_current=loader.source_is_current)
    return builder, retriever, loader
