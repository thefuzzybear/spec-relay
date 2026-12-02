"""Persistent, unqualified vectors under a separate signed build lease."""

from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path

from .errors import AuthorityError, ValidationError
from .identity import canonical_json, sha256_bytes
from .local_retrieval_authority import LocalIndexBuildAuthority
from .retrieval import (SQLiteRetrievalIndex, _LeasedIndexWriter, _retrieval_record_from_json,
                        _unit_vector, IndexBuildRequestV1, RetrievalProfileV1)


def advisory_build_digest(request, profile, *, source_generation_id, wire_model_id):
    if (not isinstance(request, IndexBuildRequestV1) or not isinstance(profile, RetrievalProfileV1)
            or not isinstance(source_generation_id, str) or not source_generation_id
            or not isinstance(wire_model_id, str) or not wire_model_id):
        raise ValidationError("Advisory index authority needs exact source and model identities.")
    body = {"namespace": request.namespace.__dict__, "source_refs": [ref.to_mapping() for ref in request.source_refs],
            "expected_active_generation": request.expected_active_generation, "profile_sha256": profile.sha256,
            "source_generation_id": source_generation_id, "wire_model_id": wire_model_id,
            "mode": "unsandboxed_unqualified"}
    return sha256_bytes(b"spec-relay/advisory-index-build/v1\0" + canonical_json(body))


class AdvisoryIndexAuthority(LocalIndexBuildAuthority):
    def __init__(self, *args, source_generation_id, wire_model_id, **kwargs):
        super().__init__(*args, **kwargs)
        self.source_generation_id, self.wire_model_id = source_generation_id, wire_model_id

    def _request_digest(self, request, profile):
        return advisory_build_digest(request, profile, source_generation_id=self.source_generation_id,
                                     wire_model_id=self.wire_model_id)


class AdvisorySQLiteIndex(SQLiteRetrievalIndex):
    """Store vectors separately so the strict generation never becomes ready."""

    def __init__(self, path):
        super().__init__(path)
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS advisory_metadata (
                    generation_id TEXT PRIMARY KEY REFERENCES retrieval_generations(generation_id),
                    source_generation_id TEXT NOT NULL, wire_model_id TEXT NOT NULL,
                    build_digest TEXT NOT NULL, qualification TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS advisory_vectors (
                    generation_id TEXT NOT NULL REFERENCES retrieval_generations(generation_id),
                    record_id TEXT NOT NULL, vector_json TEXT NOT NULL,
                    PRIMARY KEY (generation_id, record_id)
                );
            """)

    def bind(self, generation_id, source_generation_id, wire_model_id, build_digest):
        with closing(self._connect()) as db:
            db.execute("INSERT INTO advisory_metadata VALUES (?,?,?,?,?)", (generation_id,
                source_generation_id, wire_model_id, build_digest, "unsandboxed_unqualified"))

    def add_batch(self, generation_id, records):
        # The strict index only receives vector-free records. Its publication
        # cannot mark an advisory generation as ready.
        if any(record.vector is None for record in records):
            raise ValidationError("Advisory records need vectors.")
        super().add_batch(generation_id, [replace(record, vector=None) for record in records])
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.executemany("INSERT INTO advisory_vectors VALUES (?,?,?)", ((generation_id, record.ref.id,
                json.dumps(record.vector, allow_nan=False, separators=(",", ":"))) for record in records))
            db.commit()

    def publish(self, generation_id, *, expected_active_generation):
        with closing(self._connect()) as db:
            counts = db.execute("SELECT (SELECT COUNT(*) FROM retrieval_records WHERE generation_id=?) AS records, "
                "(SELECT COUNT(*) FROM advisory_vectors WHERE generation_id=?) AS vectors, "
                "(SELECT COUNT(*) FROM advisory_metadata WHERE generation_id=?) AS metadata",
                (generation_id, generation_id, generation_id)).fetchone()
            if not counts["records"] or counts["records"] != counts["vectors"] or counts["metadata"] != 1:
                raise AuthorityError("The advisory generation is incomplete.")
        super().publish(generation_id, expected_active_generation=expected_active_generation)

    def _clear_aborted_vectors(self, generation_id):
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute("SELECT status FROM retrieval_generations WHERE generation_id=?", (generation_id,)).fetchone()
            if state is not None and state["status"] == "aborted":
                db.execute("DELETE FROM advisory_vectors WHERE generation_id=?", (generation_id,))
                db.execute("DELETE FROM advisory_metadata WHERE generation_id=?", (generation_id,))
            db.commit()

    def abort(self, generation_id):
        super().abort(generation_id)
        self._clear_aborted_vectors(generation_id)

    def reconcile_fenced_operation(self, operation_id, request_sha256):
        result = super().reconcile_fenced_operation(operation_id, request_sha256)
        if result["status"] == "aborted":
            from .retrieval import fenced_generation_id
            self._clear_aborted_vectors(fenced_generation_id(operation_id, request_sha256))
        return result

    def vectors_for(self, request, profile, wire_model_id, records):
        from .retrieval import _namespace_identity, fenced_generation_id
        receipt = getattr(self, "build_receipt", None)
        if not isinstance(receipt, dict) or not isinstance(receipt.get("target"), dict):
            raise AuthorityError("The advisory generation needs its signed build receipt.")
        target = receipt["target"]
        digest, operation_id = target.get("index_request_sha256"), receipt.get("operation_id")
        if (target.get("action") != "retrieval_index_build" or not isinstance(digest, str)
                or tuple(target.get("scope", ())) != ("retrieval:index:" + digest,)
                or not isinstance(operation_id, str) or not operation_id):
            raise AuthorityError("The advisory build receipt is invalid.")
        namespace_sha, _ = _namespace_identity(request.namespace)
        with closing(self._connect()) as db:
            meta = db.execute("SELECT g.generation_id,g.profile_sha256,g.semantic_state,m.source_generation_id,"
                "m.wire_model_id,m.qualification,m.build_digest FROM retrieval_active_generation a "
                "JOIN retrieval_generations g ON g.generation_id=a.generation_id "
                "JOIN advisory_metadata m ON m.generation_id=g.generation_id "
                "WHERE a.namespace_sha256=? AND g.status='published'", (namespace_sha,)).fetchone()
            if (meta is None or meta["profile_sha256"] != profile.sha256 or meta["semantic_state"] != "unavailable"
                    or meta["source_generation_id"] != request.generation_id or meta["wire_model_id"] != wire_model_id
                    or meta["qualification"] != "unsandboxed_unqualified" or meta["build_digest"] != digest
                    or meta["generation_id"] != fenced_generation_id(operation_id, digest)):
                raise AuthorityError("No matching unqualified advisory generation is available.")
            result = []
            for record in records:
                row = db.execute("SELECT r.record_json,v.vector_json FROM retrieval_records r "
                    "JOIN advisory_vectors v ON v.generation_id=r.generation_id AND v.record_id=r.record_id "
                    "WHERE r.generation_id=? AND r.record_id=?", (meta["generation_id"], record.ref.id)).fetchone()
                if row is None:
                    raise AuthorityError("The advisory generation does not cover this source.")
                stored = _retrieval_record_from_json(row["record_json"])
                if (replace(stored, generation_id=record.generation_id) != replace(record, vector=None)):
                    raise AuthorityError("The advisory source identity or content changed.")
                try:
                    vector = json.loads(row["vector_json"])
                    if not isinstance(vector, list) or any(type(value) not in {int, float} for value in vector):
                        raise ValueError()
                    result.append(_unit_vector(vector, profile.dimension))
                except (ValueError, TypeError) as exc:
                    raise AuthorityError("The advisory vector is invalid.") from exc
            return tuple(result)


class AdvisoryIndexBuilder:
    def __init__(self, *, profile, client, admission, loader, authority, source_index, source_generation_id):
        authority.validate_composition(authority.index, loader, loader, admission)
        self.profile, self.client, self.admission, self.loader = profile, client, admission, loader
        self.authority, self.source_index, self.source_generation_id = authority, source_index, source_generation_id

    def build(self, request):
        from .retrieval import RetrievalRecordV1, _namespace_identity
        if not isinstance(request, IndexBuildRequestV1):
            raise ValidationError("Advisory index build needs a typed request.")
        if len(request.source_refs) > self.loader.source_budget.max_sources:
            raise ValidationError("Advisory sources exceed the host source budget.")
        lease = self.authority.authorize_index(request, self.profile)
        with lease as held:
            if held is not lease or lease.check(request, self.profile) is not True:
                raise AuthorityError("The advisory build lease is not current.")
            items = self.loader.load_index_inputs(request)
            if tuple(item.ref for item in items) != request.source_refs:
                raise AuthorityError("The source loader returned different records.")
            # Page the published source generation. Every authorized item must
            # match, and no source from that generation can be omitted.
            by_ref = {item.ref.id: item for item in items}
            source_namespace, _ = _namespace_identity(request.namespace)
            with closing(self.source_index._connect()) as db:
                source = db.execute("SELECT namespace_sha256,profile_sha256,status,total_records FROM retrieval_generations "
                    "WHERE generation_id=?", (self.source_generation_id,)).fetchone()
                if (source is None or source["status"] != "published" or source["namespace_sha256"] != source_namespace
                        or source["profile_sha256"] != self.profile.sha256 or source["total_records"] != len(items)):
                    raise AuthorityError("The advisory build needs the complete exact source generation.")
                cursor = db.execute("SELECT record_json FROM retrieval_records WHERE generation_id=? ORDER BY record_id",
                                    (self.source_generation_id,))
                count = 0
                while page := cursor.fetchmany(128):
                    for row in page:
                        record = _retrieval_record_from_json(row["record_json"])
                        item = by_ref.get(record.ref.id)
                        if (item is None or record.ref != item.ref or record.namespace != item.namespace
                                or record.source_revision != item.source_revision or record.source_state != item.source_state
                                or record.authority != item.authority or record.source_anchor != item.source_anchor
                                or record.text != item.text or record.exact_keys != item.exact_keys):
                            raise AuthorityError("The advisory source differs from the signed generation.")
                        count += 1
                if count != len(items):
                    raise AuthorityError("The advisory source generation is incomplete.")
            writer = _LeasedIndexWriter(self.authority.index, lease, request, self.profile)
            generation = writer.begin(request.namespace, self.profile.sha256, request.expected_active_generation)
            try:
                self.admission.require_admitted(self.profile, generation)
                digest = self.authority._request_digest(request, self.profile)
                if lease.check(request, self.profile) is not True:
                    raise AuthorityError("The advisory build lease is not current.")
                self.authority.index.bind(generation, self.source_generation_id, self.client.wire_model_id, digest)
                def cancelled():
                    try:
                        return lease.check(request, self.profile) is not True
                    except Exception:
                        return True
                for start in range(0, len(items), self.profile.max_batch):
                    batch = items[start:start + self.profile.max_batch]
                    for item in batch:
                        self.loader.source_policy.require_indexable(item)
                    if lease.check(request, self.profile) is not True:
                        raise AuthorityError("The advisory build lease is not current.")
                    vectors = self.client.embed_batch([item.text for item in batch],
                        prefix=self.profile.document_prefix, max_tokens=self.profile.max_query_tokens,
                        timeout_ms=self.profile.timeout_ms, cancellation=cancelled)
                    if len(vectors) != len(batch):
                        raise ValidationError("The server returned the wrong embedding count.")
                    records = [RetrievalRecordV1(namespace=request.namespace, generation_id=generation,
                        profile_sha256=self.profile.sha256, ref=item.ref, source_revision=item.source_revision,
                        source_state=item.source_state, authority=item.authority, source_anchor=item.source_anchor,
                        text=item.text, content_sha256=sha256_bytes(item.text.encode("utf-8")), exact_keys=item.exact_keys,
                        vector=_unit_vector(vector, self.profile.dimension)) for item, vector in zip(batch, vectors, strict=True)]
                    writer.add_batch(generation, records)
                # Reconstruct the frozen sources once more before publication.
                if tuple(self.loader.load_index_inputs(request)) != tuple(items):
                    raise AuthorityError("The advisory sources changed before publication.")
                self.admission.require_admitted(self.profile, generation)
                writer.publish(generation, expected_active_generation=request.expected_active_generation)
                return generation
            except BaseException:
                writer.abort(generation)
                raise
