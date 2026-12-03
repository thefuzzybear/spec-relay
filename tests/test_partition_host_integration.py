"""End-to-end pinned child host tests for bounded advisory partitions."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.contracts import CheckCatalog
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import CanonicalRecord, RecordRef, json_value
from ub_execute.context_bundle.local_authority import DelegationPolicyV1, UnixAuthorityService, UnixSocketPlanningFreezeProvider
from ub_execute.context_bundle.local_retrieval_authority import (
    LocalSourceReadPolicy, capability_scope, index_build_digest,
    index_dependency_digest, index_source_digest, retrieval_query_digest, source_view_digest,
)
from ub_execute.context_bundle.advisory_index import advisory_build_digest
from ub_execute.context_bundle.retrieval import IndexBuildRequestV1, IndexInputV1, RetrievalNamespaceV1, fenced_generation_id


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


class PartitionHostIntegrationTest(unittest.TestCase):
    def setUp(self):
        from test_local_retrieval_authority import LocalRetrievalAuthorityTest
        self.fixture = LocalRetrievalAuthorityTest("test_signed_advisory_build_and_query")
        self.fixture.setUp()
        self.root = Path(self.fixture.temp.name)
        self.old_service = self.fixture.service
        self.old_service.close()

        from ub_execute.context_bundle.index_sources import repository_chunking_policy_sha256
        from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1
        from ub_execute.context_bundle.local_engine_authority import MODEL_ID
        self.profile = replace(self.fixture.profile,
            model_id=MODEL_ID, chunking_policy_sha256=repository_chunking_policy_sha256(32), timeout_ms=10000)
        manifest = {"digest": sha("synthetic-manifest"), "media_type": "application/json", "byte_length": 128}
        self.manifest = manifest
        self.baseline_record = CanonicalRecord("partition-baseline", 1, "repository_baseline", 1,
            {"manifest": manifest, "tree_sha256": sha("tree"), "head_commit": "fixture-head"})
        self.baseline_ref = self.baseline_record.reference()
        self.namespace = RetrievalNamespaceV1("project", "bundle", "run",
            self.baseline_record.content_sha256, sha("overlay"))
        self.other_baseline = CanonicalRecord("other-partition-baseline", 1, "repository_baseline", 1,
            {"manifest": manifest, "tree_sha256": sha("other-tree"), "head_commit": "other-head"})
        self.other_namespace = RetrievalNamespaceV1("project", "bundle", "other-run",
            self.other_baseline.content_sha256, sha("overlay"))
        self.profile_budget = ProfileArtifactBudgetV1("partition-budget", sha("policy"), 1024 * 1024, "fixture-profile")
        self.key_path = self.root / "local-api-key"
        self.key_path.write_text("synthetic-local-token\n")
        self.key_path.chmod(0o600)
        self.other_key_path = self.root / "other-api-key"
        self.other_key_path.write_text("different-synthetic-token\n")
        self.other_key_path.chmod(0o600)
        self.wire_model_id = "fixture-model"
        self.specs = [self._make_partition("a", "src/a.py", self.namespace),
                      self._make_partition("b", "src/b.py", self.namespace),
                      self._make_partition("c", "src/c.py", self.other_namespace)]

        actions = (
            "authority_receipt_revoke", "retrieval_source_read", "planning_freeze", "source_approval",
            "retrieval_profile_admission", "retrieval_index_build", "retrieval_query", "retrieval_query_read",
            "profile_artifact_grant", "profile_artifact_read",
        )
        scopes = {"authority:revoke", "planning:freeze", "source:approve"}
        for spec in self.specs:
            scopes.update(spec["scopes"])
        self.policy = DelegationPolicyV1.approved(principal_uid=os.geteuid(), issuer="test-host",
            delegation_id="partition-host-test", delegation_version=1, allowed_actions=actions,
            allowed_scopes=tuple(sorted(scopes)), expires_at=10**12,
            bootstrap_signer=self.fixture.bootstrap)
        self.service = UnixAuthorityService(self.root / "partition-host.sock", self.root / "partition-host.sqlite",
            signer=self.fixture.host, bootstrap_verifier=self.fixture.bootstrap, bootstrap_policy=self.policy).start()
        self.addCleanup(self.service.close)
        self.provider = UnixSocketPlanningFreezeProvider(self.root / "partition-host.sock", self.fixture.host)

    def tearDown(self):
        self.fixture.doCleanups()

    def _issue(self, action, scope, operation_id, **extra):
        target = {"action": action, "workflow_stream": "host:partition-test", "policy_sha256": self.policy.policy_sha256,
            "scope": [scope], "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            **extra}
        return self.provider.issue_authority_receipt(target, operation_id=operation_id,
            operation_sha256=sha(operation_id))

    def _make_partition(self, label, path, namespace):
        item = IndexInputV1(namespace, RecordRef(f"source-{label}", 1, "source", 1, sha("ref-" + label)),
            "revision-1", "accepted", "synthetic_source", path, f"synthetic content for {label}", (path,))
        view_digest = source_view_digest(namespace, self.baseline_ref if namespace == self.namespace else self.other_baseline.reference(),
            "planning:" + label, "history:" + label)
        source_digest = index_source_digest(item)
        request = IndexBuildRequestV1(namespace, (item.ref,))
        lexical_digest = index_build_digest(request, self.profile, lexical_only=True)
        build_operation = "lexical-receipt-" + label
        generation = fenced_generation_id(build_operation, lexical_digest)
        modes = ("dense", "exact", "fts5")
        query_digest = retrieval_query_digest(namespace, generation, self.profile.sha256, modes, 100)
        advisory_digest = advisory_build_digest(request, self.profile,
            source_generation_id=generation, wire_model_id=self.wire_model_id)
        scopes = {
            capability_scope("view", view_digest), capability_scope("source", source_digest),
            "retrieval:profile:" + self.profile.sha256, "retrieval:index:" + lexical_digest,
            "retrieval:index:" + advisory_digest, "retrieval:query:" + query_digest,
        }
        baseline_record = self.baseline_record if namespace == self.namespace else self.other_baseline
        return {"label": label, "path": path, "namespace": namespace, "item": item,
            "baseline_record": baseline_record,
            "view_digest": view_digest, "source_digest": source_digest, "request": request,
            "lexical_digest": lexical_digest, "build_operation": build_operation,
            "generation": generation, "modes": modes, "query_digest": query_digest,
            "advisory_digest": advisory_digest, "scopes": scopes}

    def _host_receipts(self, spec):
        label = spec["label"]
        view = self._issue("retrieval_source_read", capability_scope("view", spec["view_digest"]),
            "view-" + label, source_scope_sha256=spec["view_digest"], source_scope_kind="view")
        source = self._issue("retrieval_source_read", capability_scope("source", spec["source_digest"]),
            "source-" + label, source_scope_sha256=spec["source_digest"], source_scope_kind="source")
        frozen = self._issue("planning_freeze", "planning:freeze", "freeze-" + label)
        approved = self._issue("source_approval", "source:approve", "approved-" + label)
        profile = self._issue("retrieval_profile_admission", "retrieval:profile:" + self.profile.sha256,
            "profile-" + label, profile_sha256=self.profile.sha256)
        source_policy = LocalSourceReadPolicy(self.provider,
            {capability_scope("view", spec["view_digest"]): view,
             capability_scope("source", spec["source_digest"]): source},
            approval_receipts=(frozen, approved, profile))
        deps = source_policy.dependency_receipts()
        lexical = self._issue("retrieval_index_build", "retrieval:index:" + spec["lexical_digest"],
            "lexical-receipt-" + label, index_request_sha256=spec["lexical_digest"],
            dependency_receipts_sha256=index_dependency_digest(deps))
        query = self._issue("retrieval_query", "retrieval:query:" + spec["query_digest"], "query-" + label,
            query_policy_sha256=spec["query_digest"])
        advisory = self._issue("retrieval_index_build", "retrieval:index:" + spec["advisory_digest"],
            "advisory-receipt-" + label, index_request_sha256=spec["advisory_digest"],
            dependency_receipts_sha256=index_dependency_digest(deps))
        return {"view": view, "source": source, "freeze": frozen, "approved": approved,
            "profile": profile, "source_policy": source_policy, "lexical": lexical,
            "query": query, "advisory": advisory}

    def _child_config(self, spec, receipts, *, api_key_path=None):
        config = self._base_host_config(receipts["query"], api_key_path=api_key_path or self.key_path, spec=spec)
        baseline_record = spec["baseline_record"]
        manifest = dict(baseline_record.body["manifest"])
        config["source_retrieval"] = {
            "baseline": {"record": {"id": baseline_record.id, "revision": baseline_record.revision,
                "kind": baseline_record.kind, "schema_version": baseline_record.schema_version,
                "body": json_value(baseline_record.body), "content_sha256": baseline_record.content_sha256},
                "manifest": manifest, "repository_root": str(self.root), "object_format": "sha1",
                "head_commit": baseline_record.body["head_commit"], "tree_sha256": baseline_record.body["tree_sha256"], "entry_count": 1,
                "excluded": [], "unsupported_capabilities": []},
            "artifact_budget": {"budget_id": self.profile_budget.budget_id,
                "policy_sha256": self.profile_budget.policy_sha256,
                "byte_ceiling": self.profile_budget.byte_ceiling, "profile_scope": self.profile_budget.profile_scope},
            "source_budget": {"max_sources": 64, "max_source_bytes": 1024 * 1024},
            "planning_stream": "planning:" + spec["label"], "history_stream": "history:" + spec["label"],
            "source_receipts": {
                capability_scope("view", spec["view_digest"]): receipts["view"],
                capability_scope("source", spec["source_digest"]): receipts["source"]},
            "approval_receipts": [receipts["freeze"], receipts["approved"], receipts["profile"]],
            "profile_receipt": receipts["profile"], "classification_contexts": {},
            "policy_sha256": self.policy.policy_sha256,
            "repository_chunk_bytes": 32, "repository_partition_paths": [spec["path"]],
            "lexical_index_build": {"receipt": receipts["lexical"],
                "lock_directory": str(self.root / ("locks-lexical-" + spec["label"]))},
            "advisory_index_build": {"receipt": receipts["advisory"],
                "lock_directory": str(self.root / ("locks-advisory-" + spec["label"]))},
        }
        for name in ("locks-lexical-" + spec["label"], "locks-advisory-" + spec["label"]):
            (self.root / name).mkdir(mode=0o700, exist_ok=True)
        return config

    def _base_host_config(self, query_receipt, *, api_key_path, spec=None):
        spec = self.specs[0] if spec is None else spec
        host_key = self.fixture.host.public_key_path
        return {"version": 1, "socket_path": str(self.root / "partition-host.sock"),
            "host_public_key_path": str(host_key),
            "host_public_key_sha256": hashlib.sha256(host_key.read_bytes()).hexdigest(),
            "openssl_path": str(self.fixture.openssl),
            "openssl_sha256": hashlib.sha256(self.fixture.openssl.read_bytes()).hexdigest(),
            "check_catalog": [], "check_catalog_sha256": CheckCatalog(()).content_sha256,
            "retrieval_query": {"namespace": spec["namespace"].__dict__,
                "generation_id": spec["generation"], "profile": self.profile.__dict__,
                "modes": list(spec["modes"]), "max_candidates": 100,
                "receipt": spec.get("receipts", {}).get("query", query_receipt)},
            "user_managed_mlx": {"api_key_path": str(api_key_path), "wire_model_id": self.wire_model_id}}

    def _write_config(self, name, config):
        path = self.root / name
        path.write_text(json.dumps(config, sort_keys=True))
        path.chmod(0o600)
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def test_pinned_child_hosts_query_two_signed_partitions_end_to_end(self):
        from ub_execute.context_bundle.host_config import compose_host_runtime
        from ub_execute.tools import call

        receipts = [self._host_receipts(spec) for spec in self.specs[:2]]
        for spec, current in zip(self.specs[:2], receipts):
            spec["receipts"] = current
        children = []
        for spec, current in zip(self.specs[:2], receipts):
            child_config = self._child_config(spec, current)
            child_path, child_sha = self._write_config("child-" + spec["label"] + ".json", child_config)
            children.append({"config_path": str(child_path), "config_sha256": child_sha})
        parent = self._base_host_config(receipts[0]["query"], api_key_path=self.key_path)
        parent["advisory_partition_hosts"] = children
        parent_path, parent_sha = self._write_config("parent.json", parent)
        task_host = object()
        runtime = compose_host_runtime(self.root / "parent-runtime", False,
            config_path=parent_path, config_sha256=parent_sha, context_task_lifecycle_host=task_host)
        self.assertIs(task_host, runtime.context_task_lifecycle_host)
        self.assertEqual(2, len(runtime._context_partition_hosts))
        loaded = runtime._context_partition_hosts
        runtime.store.root.chmod(0o700)

        # The composed loaders use synthetic source inputs, while each host keeps
        # its real signed source policy, index builder, query receipt, and lease.
        for child, spec in zip(loaded, self.specs[:2]):
            child.context_index_builder.writer.path.chmod(0o600)
            child.context_advisory_index.path.chmod(0o600)
            loader = child.context_index_builder.source_loader
            loader._verified_inputs = lambda item=spec["item"]: (item,)
            request = {"namespace": spec["namespace"].__dict__,
                "source_refs": [spec["item"].ref.to_mapping()], "expected_active_generation": None}
            built = call(child, "context_index_build", {"request": request})
            self.assertEqual(spec["generation"], built["generation_id"])
            child.context_user_managed_mlx.embed_batch = lambda texts, **kwargs: tuple((1.0, 0.0, 0.0) for _ in texts)
            advisory_built = call(child, "context_index_build_user_managed", {"request": request})
            self.assertFalse(advisory_built["evidence_eligible"])

        parent_client = runtime.context_user_managed_mlx
        calls = []
        def embed(texts, **kwargs):
            calls.append(tuple(texts))
            return tuple((1.0, 0.0, 0.0) for _ in texts)
        parent_client.embed_batch = embed
        query = {"namespace": self.namespace.__dict__, "query": "synthetic", "query_kind": "document", "limit": 10}
        result = call(runtime, "context_retrieve_partitions_user_managed", {"request": query})
        self.assertEqual([("synthetic",)], calls)
        self.assertEqual(2, len(result["partitions"]))
        self.assertEqual(2, len({item["partition_sha256"] for item in result["partitions"]}))
        self.assertEqual({item["generation"] for item in self.specs[:2]},
            {item["generation_id"] for item in result["partitions"]})
        self.assertEqual({"source-a", "source-b"}, {item["record_id"] for item in result["hits"]})
        self.assertFalse(result["repository_complete"])
        self.assertFalse(result["evidence_eligible"])
        self.assertEqual("unsandboxed_unqualified", result["qualification"])

    def test_pinned_children_reject_bad_pin_credentials_and_namespace(self):
        from ub_execute.context_bundle.host_config import compose_host_runtime

        receipts = [self._host_receipts(spec) for spec in self.specs]
        for spec, current in zip(self.specs, receipts):
            spec["receipts"] = current
        paths = []
        for index, (spec, current) in enumerate(zip(self.specs, receipts)):
            child_config = self._child_config(spec, current,
                api_key_path=self.other_key_path if index == 1 else self.key_path)
            child_path, child_sha = self._write_config(f"mismatch-child-{index}.json", child_config)
            paths.append({"config_path": str(child_path), "config_sha256": child_sha})

        parent = self._base_host_config(receipts[0]["query"], api_key_path=self.key_path)
        parent["advisory_partition_hosts"] = [paths[0], {**paths[1], "config_sha256": "0" * 64}]
        path, digest = self._write_config("bad-pin-parent.json", parent)
        with self.assertRaises(AuthorityError):
            compose_host_runtime(self.root / "bad-pin-runtime", False, config_path=path, config_sha256=digest)

        parent["advisory_partition_hosts"] = paths[:2]
        path, digest = self._write_config("bad-credential-parent.json", parent)
        with self.assertRaises(AuthorityError):
            compose_host_runtime(self.root / "bad-credential-runtime", False, config_path=path, config_sha256=digest)

        # The third child has valid signatures and a different signed namespace.
        # Its composition must fail when the partition aggregate checks namespace equality.
        child2 = self._child_config(self.specs[2], receipts[2])
        child2_path, child2_sha = self._write_config("other-namespace-child.json", child2)
        parent["advisory_partition_hosts"] = [paths[0],
            {"config_path": str(child2_path), "config_sha256": child2_sha}]
        parent["retrieval_query"] = {**parent["retrieval_query"], "receipt": receipts[0]["query"]}
        path, digest = self._write_config("bad-namespace-parent.json", parent)
        with self.assertRaises(AuthorityError):
            compose_host_runtime(self.root / "bad-namespace-runtime", False, config_path=path, config_sha256=digest)
