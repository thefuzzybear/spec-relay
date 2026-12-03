"""Disposable signed-host tests for exact retrieval source capabilities."""

from contextlib import closing
from dataclasses import replace

import hashlib
import json
import os
import sqlite3
import threading
from pathlib import Path
import shutil
import platform
import sys
import subprocess
import tempfile
import time
import unittest

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.identity import RecordRef
from ub_execute.context_bundle.local_authority import (DelegationPolicyV1, OpenSSLEd25519Key,
    UnixAuthorityService, UnixSocketPlanningFreezeProvider, profile_artifact_access_sha256)
from ub_execute.context_bundle.local_retrieval_authority import (LocalSourceReadPolicy, capability_scope,
    index_source_digest, index_source_set_digest, source_view_digest, index_build_digest, index_dependency_digest,
    LocalIndexBuildAuthority, LocalProfileAdmission, LocalRetrievalAuthorizer, retrieval_query_digest)
from ub_execute.context_bundle.local_engine_authority import EngineLaunchSpec, EngineRunFence, verify_engine_launch
from ub_execute.context_bundle.retrieval import (IndexBuildRequestV1, IndexInputV1, RetrievalNamespaceV1,
    RetrievalProfileV1, RetrievalRecordV1, RetrievalRequestV1, SQLiteRetrievalIndex, fenced_generation_id)


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


class LocalRetrievalAuthorityTest(unittest.TestCase):
    def setUp(self):
        openssl = shutil.which("openssl")
        if openssl is None:
            self.skipTest("OpenSSL is required for disposable Ed25519 keys.")
        self.temp = tempfile.TemporaryDirectory(prefix="retrieval-authority-", dir="/private/tmp")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        def key(name):
            private, public = root / (name + ".pem"), root / (name + ".pub")
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                           check=True, capture_output=True)
            os.chmod(private, 0o600)
            subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                           check=True, capture_output=True)
            return OpenSSLEd25519Key(public_key_path=public, private_key_path=private, openssl=openssl)
        bootstrap, host = key("bootstrap"), key("host")
        self.host, self.bootstrap, self.openssl = host, bootstrap, Path(openssl).resolve()
        baseline_sha = sha("baseline")
        baseline_id = "baseline"
        if self._testMethodName == "test_spark_partition_live_mlx_index":
            from ub_execute.context_bundle.storage import BundleStore
            saved = BundleStore(Path(os.environ["SPEC_RELAY_SPARK_BASELINE_DB"]))
            baseline_sha = saved.events("repository-baseline:spark-test-baseline")[-1]["payload"]["baseline_sha256"]
            baseline_id = "spark-test-baseline"
        self.namespace = RetrievalNamespaceV1("project", "bundle", "run", baseline_sha, sha("history"))
        self.baseline = RecordRef(baseline_id, 1, "repository_baseline", 1, self.namespace.baseline_sha256)
        ref = RecordRef("source", 1, "source", 1, sha("record"))
        self.item = IndexInputV1(self.namespace, ref, "rev-1", "accepted", "frozen_plan", "record:1", "approved text")
        self.other_item = replace(self.item, ref=replace(ref, id="source-2", content_sha256=sha("record-2")),
                                  text="second authorized")
        self.view_digest = source_view_digest(self.namespace, self.baseline, "planning:one", "runtime:one")
        self.source_digest = index_source_digest(self.item)
        self.view_scope = capability_scope("view", self.view_digest)
        self.source_scope = capability_scope("source", self.source_digest)
        self.source_set_members = sorted([self.source_digest, index_source_digest(self.other_item)])
        self.source_set_digest = index_source_set_digest(self.source_set_members)
        self.source_set_scope = capability_scope("source_set", self.source_set_digest)
        self.full_repo_scope = None
        if self._testMethodName == "test_spark_partition_live_mlx_index":
            from test_bundle_baseline import TestProfileArtifactWriter
            from ub_execute.context_bundle.baseline import read_repository_baseline_inventory, read_repository_baseline_partition
            from ub_execute.context_bundle.contracts import ArtifactReference
            from ub_execute.context_bundle.index_sources import plan_repository_partitions, repository_file_chunks
            from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1
            ref = ArtifactReference(**saved.events("repository-baseline:spark-test-baseline")[-1]["payload"]["manifest_artifact"])
            writer = TestProfileArtifactWriter(saved)
            budget = ProfileArtifactBudgetV1("partition", "b" * 64, 64 * 1024 * 1024, "fixture")
            inventory = read_repository_baseline_inventory(saved, writer, ref, budget, operation_id="spark-live-inventory")
            plans = plan_repository_partitions(inventory, chunk_bytes=2000, max_sources=3000,
                max_bytes=64 * 1024 * 1024, reserved_sources=128, reserved_bytes=1024 * 1024)
            partition = read_repository_baseline_partition(saved, writer, ref, budget,
                operation_id="spark-live-partition", selected_paths=plans[0].paths)
            items = []
            for path, raw in sorted(partition.raw_artifacts.items()):
                try:
                    items.extend(repository_file_chunks(self.namespace, baseline_sha, partition.entries[path], raw, 2000))
                except UnicodeDecodeError:
                    continue
            self.full_repo_items = tuple(items)
            self.full_repo_members = sorted(index_source_digest(item) for item in items)
            self.full_repo_digest = index_source_set_digest(self.full_repo_members)
            self.full_repo_scope = capability_scope("source_set", self.full_repo_digest)
            self.source_set_members, self.source_set_digest, self.source_set_scope = (
                self.full_repo_members, self.full_repo_digest, self.full_repo_scope)
        if self._testMethodName in {"test_full_repository_chunk_permissions", "test_full_repository_signed_lexical_build", "test_full_repository_live_mlx_index"}:
            from ub_execute.context_bundle.index_sources import repository_file_chunks
            from types import SimpleNamespace
            import stat
            repo = Path(os.environ["SPEC_RELAY_FULL_REPO_PATH"]).resolve(strict=True)
            names = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], check=True,
                                   capture_output=True).stdout.decode().split("\0")
            items = []
            for name in filter(None, names):
                path = repo / name
                if path.is_symlink() or not path.is_file():
                    raise AssertionError("The full repository test requires regular tracked files.")
                raw = path.read_bytes()
                entry = SimpleNamespace(path=name, raw_sha256=hashlib.sha256(raw).hexdigest(),
                                        byte_length=len(raw), mode=stat.S_IMODE(path.stat().st_mode))
                chunks = tuple(repository_file_chunks(self.namespace, self.namespace.baseline_sha256, entry, raw, 2000))
                if b"".join(item.text.encode() for item in chunks) != raw:
                    raise AssertionError("A chunk did not reconstruct its source file.")
                items.extend(chunks)
            self.full_repo_items = tuple(items)
            self.full_repo_members = sorted(index_source_digest(item) for item in items)
            self.full_repo_digest = index_source_set_digest(self.full_repo_members)
            self.full_repo_scope = capability_scope("source_set", self.full_repo_digest)
            if self._testMethodName in {"test_full_repository_signed_lexical_build", "test_full_repository_live_mlx_index"}:
                self.source_set_members = self.full_repo_members
                self.source_set_digest = self.full_repo_digest
                self.source_set_scope = self.full_repo_scope
        if self._testMethodName in {"test_live_mlx_with_signed_host_and_lexical_generation", "test_full_repository_live_mlx_index", "test_spark_partition_live_mlx_index"}:
            from ub_execute.context_bundle.local_engine_authority import MODEL_ID
            from ub_execute.context_bundle.index_sources import repository_chunking_policy_sha256
            self.profile = RetrievalProfileV1("live-fixture", MODEL_ID, sha("fixture-weights"),
                sha("fixture-tokenizer"), sha("fixture-inference"), "l2_unit_v1", 768,
                "title: none | text: ", "task: code | query: ", "task: search | query: ",
                repository_chunking_policy_sha256(2000) if self._testMethodName in {"test_full_repository_live_mlx_index", "test_spark_partition_live_mlx_index"}
                else sha("fixture-chunking"), timeout_ms=120000)
        else:
            self.profile = RetrievalProfileV1("test", "model", sha("weights"), sha("tokenizer"), sha("inference"),
                "l2_unit_v1", 3, "doc: ", "code: ", "query: ", sha("chunking"))
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.storage import ProfileArtifactAccessRequestV1
        self.artifact_bytes = b"profile artifact fixture"
        self.artifact_ref = ArtifactReference(hashlib.sha256(self.artifact_bytes).hexdigest(), "text/plain", len(self.artifact_bytes))
        self.artifact_digest = profile_artifact_access_sha256(ProfileArtifactAccessRequestV1(
            "read", self.artifact_ref, "fixture-budget", sha("placeholder"), 1024,
            "fixture-profile", "profile_artifact", "fixture-operation"))
        self.artifact_scope = "profile:artifact:" + self.artifact_digest
        self.write_digest = profile_artifact_access_sha256(ProfileArtifactAccessRequestV1(
            "write", self.artifact_ref, "fixture-budget", sha("placeholder"), 1024,
            "fixture-profile", "profile_artifact", "fixture-operation"))
        self.write_scope = "profile:artifact:" + self.write_digest
        if self._testMethodName in {"test_full_repository_signed_lexical_build", "test_full_repository_live_mlx_index", "test_spark_partition_live_mlx_index"}:
            refs = tuple(item.ref for item in self.full_repo_items)
        else:
            refs = (ref, self.other_item.ref) if self._testMethodName == "test_signed_set_builds_exact_sources" else (ref,)
        self.request = IndexBuildRequestV1(self.namespace, refs)
        self.index_digest = index_build_digest(self.request, self.profile)
        self.index_scope = "retrieval:index:" + self.index_digest
        self.lexical_index_digest = index_build_digest(self.request, self.profile, lexical_only=True)
        self.lexical_index_scope = "retrieval:index:" + self.lexical_index_digest
        self.generation_id = fenced_generation_id("lexical-build", self.lexical_index_digest)
        self.query_modes = (("dense", "exact", "fts5")
                            if self._testMethodName in {"test_live_mlx_with_signed_host_and_lexical_generation", "test_signed_advisory_build_and_query", "test_full_repository_live_mlx_index", "test_spark_partition_live_mlx_index"}
                            else ("exact", "fts5"))
        self.query_digest = retrieval_query_digest(self.namespace, self.generation_id, self.profile.sha256,
                                                   self.query_modes, 100)
        self.query_scope = "retrieval:query:" + self.query_digest
        from ub_execute.context_bundle.advisory_index import advisory_build_digest
        advisory_wire_model = (os.environ["SPEC_RELAY_LIVE_MLX_WIRE_MODEL_ID"]
                               if self._testMethodName in {"test_live_mlx_with_signed_host_and_lexical_generation", "test_full_repository_live_mlx_index", "test_spark_partition_live_mlx_index"}
                               else "fixture-model")
        self.advisory_digest = advisory_build_digest(self.request, self.profile,
            source_generation_id=self.generation_id, wire_model_id=advisory_wire_model)
        self.advisory_scope = "retrieval:index:" + self.advisory_digest
        self.engine_spec = EngineLaunchSpec("/fixture/rapid-mlx", sha("cli"), 4096,
            "/fixture/runtime.lock", sha("runtime"), 4096, "/fixture/model", "/fixture/scratch",
            "/fixture/policy.sb", sha("policy"), 4096, 4096, 4096, sha("report"),
            (subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], text=True).strip()
             if sys.platform == "darwin" else "fixture-build"), "arm64", 12345, 2, 1000, 5000, 2000, 2, sha("native library"),
            "/fixture/guard", sha("guard"), 4096)
        self.engine_scope = "retrieval:engine:" + self.engine_spec.sha256
        self.qualification_scope = "retrieval:qualification:" + self.engine_spec.sha256
        self.policy = DelegationPolicyV1.approved(principal_uid=os.geteuid(), issuer="test-host",
            delegation_id="test-delegation", delegation_version=1,
            allowed_actions=("authority_receipt_revoke", "retrieval_source_read", "retrieval_index_build",
                             "planning_freeze", "source_approval", "retrieval_profile_admission",
                             "retrieval_engine_launch", "retrieval_engine_qualification", "retrieval_engine_run", "retrieval_query",
                             "profile_artifact_grant", "profile_artifact_read", "profile_artifact_write_grant",
                             "profile_artifact_write", "retrieval_query_read", "context_frozen_bundle_publish"),
            allowed_scopes=("authority:revoke", "planning:freeze", "source:approve", self.index_scope, self.lexical_index_scope, self.advisory_scope,
                            "retrieval:profile:" + self.profile.sha256, self.engine_scope,
                            self.qualification_scope, self.view_scope, self.source_scope, self.source_set_scope, self.query_scope,
                            self.artifact_scope, self.write_scope, *((self.full_repo_scope,) if self.full_repo_scope and self.full_repo_scope != self.source_set_scope else ())),
            expires_at=time.time() + 3600, bootstrap_signer=bootstrap)
        self.service = UnixAuthorityService(root / "host.sock", root / "host.sqlite", signer=host,
            bootstrap_verifier=bootstrap, bootstrap_policy=self.policy).start()
        self.addCleanup(self.service.close)
        self.provider = UnixSocketPlanningFreezeProvider(root / "host.sock", host)

    def test_dense_query_mode_has_a_distinct_signed_policy_digest(self):
        lexical = retrieval_query_digest(self.namespace, self.generation_id, self.profile.sha256, ("exact", "fts5"), 100)
        dense = retrieval_query_digest(self.namespace, self.generation_id, self.profile.sha256, ("dense", "exact", "fts5"), 100)
        self.assertNotEqual(lexical, dense)
        with self.assertRaises(ValidationError):
            retrieval_query_digest(self.namespace, self.generation_id, self.profile.sha256, ("exact", "dense"), 100)

    def test_publication_lease_rejects_uncommitted_freeze(self):
        common = {"workflow_stream": "planning:fixture", "policy_sha256": self.policy.policy_sha256,
                  "expected_parent_revision": 0, "expected_state_head_sha256": None,
                  "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
                  "target_record_ref": {"id": "bundle"}, "source_record_refs": [{"id": "source"}],
                  "graph_binding_sha256": sha("graph"), "report_set_sha256": sha("reports")}
        freeze_target = {**common, "action": "planning_freeze", "scope": ["planning:freeze"]}
        source_target = {**common, "action": "source_approval", "scope": ["source:approve"]}
        publish_target = {**common, "action": "context_frozen_bundle_publish", "scope": [self.index_scope]}
        freeze = self.provider.issue_authority_receipt(freeze_target, operation_id="pub-freeze", operation_sha256=sha("freeze"))
        source = self.provider.issue_authority_receipt(source_target, operation_id="pub-source", operation_sha256=sha("source"))
        publish_sha = sha("publish")
        publish = self.provider.issue_authority_receipt(publish_target, operation_id="pub-operation", operation_sha256=publish_sha)
        dependencies = sorted([freeze, source], key=lambda item: item["receipt_id"])
        with self.assertRaises(AuthorityError):
            self.provider.acquire_index_lease(publish, {**publish_target, "operation_sha256": publish_sha},
                                               operation_id="pub-operation", dependencies=dependencies)

    def test_profile_artifact_read_holds_capability_through_operation(self):
        from ub_execute.context_bundle.authority import AuthorityVerifier
        from ub_execute.context_bundle.storage import BundleStore, ProfileArtifactAccessRequestV1, ProfileArtifactBudgetV1
        target = {"action": "profile_artifact_grant", "workflow_stream": "host:artifact",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.artifact_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "artifact_access_sha256": self.artifact_digest}
        receipt = self.provider.issue_authority_receipt(target, operation_id="artifact-grant", operation_sha256=sha("grant"))
        reader = UnixSocketPlanningFreezeProvider(Path(self.temp.name) / "host.sock", self.host,
                                                 profile_artifact_receipts={self.artifact_digest: receipt})
        store = BundleStore(Path(self.temp.name) / "artifacts.sqlite")
        store.put_artifact(self.artifact_bytes, "text/plain")
        budget = ProfileArtifactBudgetV1("fixture-budget", self.policy.policy_sha256, 1024, "fixture-profile")
        verifier = AuthorityVerifier(reader, store)
        self.assertEqual(self.artifact_bytes, verifier.read_profile_artifact(self.artifact_ref, budget, operation_id="read-one"))
        with self.assertRaises(AuthorityError):
            verifier.read_profile_artifact(self.artifact_ref, budget, operation_id="read-one")
        self.assertEqual(self.artifact_bytes, verifier.read_profile_artifact(self.artifact_ref, budget, operation_id="read-two"))
        request = ProfileArtifactAccessRequestV1("read", self.artifact_ref, budget.budget_id, budget.policy_sha256,
                                                budget.byte_ceiling, budget.profile_scope, "profile_artifact", "held-read")
        with reader.admit_profile_artifact_access(request):
            with self.assertRaises(AuthorityError):
                self.provider.revoke_receipt(receipt["receipt_id"], operation_id="blocked-artifact-revoke")
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="artifact-revoke")
        with self.assertRaises(AuthorityError):
            verifier.read_profile_artifact(self.artifact_ref, budget, operation_id="read-revoked")
        replacement = self.provider.issue_authority_receipt(target, operation_id="artifact-grant-two", operation_sha256=sha("grant-two"))
        reader = UnixSocketPlanningFreezeProvider(Path(self.temp.name) / "host.sock", self.host,
                                                 profile_artifact_receipts={self.artifact_digest: replacement})
        request = ProfileArtifactAccessRequestV1("read", self.artifact_ref, budget.budget_id, budget.policy_sha256,
                                                budget.byte_ceiling, budget.profile_scope, "profile_artifact", "crashed-read")
        manager = reader.admit_profile_artifact_access(request)
        manager.__enter__()
        from unittest.mock import patch
        with patch("ub_execute.context_bundle.local_authority.time.time", return_value=time.time() + 31):
            self.provider.revoke_receipt(replacement["receipt_id"], operation_id="expired-artifact-revoke")
            with self.assertRaises(AuthorityError):
                manager.__exit__(None, None, None)

    def test_profile_artifact_write_requires_distinct_host_grant_and_lease(self):
        from ub_execute.context_bundle.authority import AuthorityVerifier
        from ub_execute.context_bundle.storage import BundleStore, ProfileArtifactAccessRequestV1, ProfileArtifactBudgetV1
        budget = ProfileArtifactBudgetV1("fixture-budget", self.policy.policy_sha256, 1024, "fixture-profile")
        target = {"action": "profile_artifact_write_grant", "workflow_stream": "host:artifact",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.write_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "artifact_access_sha256": self.write_digest}
        receipt = self.provider.issue_authority_receipt(target, operation_id="write-grant", operation_sha256=sha("write-grant"))
        writer = UnixSocketPlanningFreezeProvider(Path(self.temp.name) / "host.sock", self.host,
                                                 profile_artifact_receipts={self.write_digest: receipt})
        store = BundleStore(Path(self.temp.name) / "writes.sqlite")
        verifier = AuthorityVerifier(writer, store)
        self.assertEqual(self.artifact_ref, verifier.write_profile_artifact(self.artifact_bytes, "text/plain", budget, operation_id="write-one"))
        with self.assertRaises(AuthorityError):
            verifier.read_profile_artifact(self.artifact_ref, budget, operation_id="read-with-write-grant")
        read_target = {**target, "action": "profile_artifact_grant", "scope": [self.artifact_scope],
                       "artifact_access_sha256": self.artifact_digest}
        read_receipt = self.provider.issue_authority_receipt(read_target, operation_id="read-grant-for-write",
                                                             operation_sha256=sha("read-grant-for-write"))
        forged_target = {**read_target, "action": "profile_artifact_write",
                         "artifact_capability_receipt_id": read_receipt["receipt_id"]}
        forged_sha = sha("write-with-read-capability")
        forged_receipt = self.provider.issue_authority_receipt(forged_target, operation_id="forged-write",
                                                               operation_sha256=forged_sha)
        with self.assertRaises(AuthorityError):
            self.provider.acquire_index_lease(forged_receipt, {**forged_target, "operation_sha256": forged_sha},
                                              operation_id="forged-write", dependencies=[read_receipt])
        request = ProfileArtifactAccessRequestV1("write", self.artifact_ref, budget.budget_id, budget.policy_sha256,
                                                budget.byte_ceiling, budget.profile_scope, "profile_artifact", "held-write")
        with writer.admit_profile_artifact_access(request):
            with self.assertRaises(AuthorityError):
                self.provider.revoke_receipt(receipt["receipt_id"], operation_id="blocked-write-revoke")
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-write")
        with self.assertRaises(AuthorityError):
            verifier.write_profile_artifact(self.artifact_bytes, "text/plain", budget, operation_id="write-revoked")

    def test_host_fenced_lexical_publication_and_query_with_fixture_source(self):
        from ub_execute.context_bundle.index_sources import RepositoryIndexSourceLoader
        from ub_execute.context_bundle.host_index import _FencedRetriever, _ProfiledAuthorizer
        from ub_execute.context_bundle.retrieval import AuthorizedIndexBuilder, HybridContextRetriever
        from ub_execute.runtime import Runtime
        authority, index, _, _, profile_receipt = self._build_fence("lexical")
        loader = object.__new__(RepositoryIndexSourceLoader)
        loader.namespace, loader.source_policy = self.namespace, authority.source_policy
        # This fixture supplies one exact source; the separate source tests cover baseline replay.
        loader._verified_inputs = lambda: (self.item,)
        admission = LocalProfileAdmission(self.provider, profile_receipt)
        builder = AuthorizedIndexBuilder(profile=self.profile, embedder=None, admission=admission,
            input_authority=loader, writer=index, source_loader=loader, build_authorizer=authority, lexical_only=True)
        runtime = Runtime(Path(self.temp.name) / "lexical-runtime")
        runtime.context_index_builder = builder
        built = runtime.context_index_build({"namespace": self.namespace.__dict__,
            "source_refs": [self.item.ref.to_mapping()], "expected_active_generation": None})
        self.assertEqual(self.generation_id, built["generation_id"])
        target = {"action": "retrieval_query", "workflow_stream": "host:query",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.query_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "query_policy_sha256": self.query_digest}
        receipt = self.provider.issue_authority_receipt(target, operation_id="lexical-query", operation_sha256=sha("query"))
        query = LocalRetrievalAuthorizer(self.provider, receipt, namespace=self.namespace,
            generation_id=self.generation_id, profile=self.profile, modes=("exact", "fts5"), max_candidates=100)
        inner = HybridContextRetriever(profile=self.profile, authorizer=_ProfiledAuthorizer(query, admission, self.profile),
            index=index, embedder=None, admission=admission, source_is_current=loader.source_is_current)
        runtime.context_retriever = _FencedRetriever(inner, query, authority.source_policy, self.provider)
        request = {"namespace": self.namespace.__dict__, "generation_id": self.generation_id,
                   "query": "approved", "query_kind": "document"}
        result = runtime.context_retrieve(request)
        self.assertEqual("lexical_only", result["retrieval_mode"])
        self.assertEqual([self.item.ref.id], [row["record_id"] for row in result["hits"]])
        with self.assertRaises(AuthorityError):
            runtime.context_retrieve({**request, "require_semantic": True})

    def test_signed_advisory_build_and_query(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.index_sources import RepositoryIndexSourceLoader
        from ub_execute.context_bundle.host_index import _FencedRetriever, _ProfiledAuthorizer
        from ub_execute.context_bundle.advisory_index import AdvisoryIndexAuthority, AdvisoryIndexBuilder, AdvisorySQLiteIndex
        from ub_execute.context_bundle.retrieval import AuthorizedIndexBuilder, HybridContextRetriever
        from ub_execute.runtime import Runtime
        from ub_execute.tools import call

        authority, source_index, _, _, profile_receipt = self._build_fence("lexical")
        loader = object.__new__(RepositoryIndexSourceLoader)
        loader.namespace, loader.source_policy = self.namespace, authority.source_policy
        loader.source_budget = SimpleNamespace(max_sources=10)
        loader._verified_inputs = lambda: (self.item,)
        admission = LocalProfileAdmission(self.provider, profile_receipt)
        lexical = AuthorizedIndexBuilder(profile=self.profile, embedder=None, admission=admission,
            input_authority=loader, writer=source_index, source_loader=loader, build_authorizer=authority, lexical_only=True)
        runtime = Runtime(Path(self.temp.name) / "advisory-runtime")
        runtime.context_index_builder = lexical
        build = {"namespace": self.namespace.__dict__, "source_refs": [self.item.ref.to_mapping()],
                 "expected_active_generation": None}
        self.assertEqual(self.generation_id, call(runtime, "context_index_build", {"request": build})["generation_id"])
        target = {"action": "retrieval_query", "workflow_stream": "host:query",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.query_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "query_policy_sha256": self.query_digest}
        receipt = self.provider.issue_authority_receipt(target, operation_id="advisory-query", operation_sha256=sha("query"))
        query = LocalRetrievalAuthorizer(self.provider, receipt, namespace=self.namespace,
            generation_id=self.generation_id, profile=self.profile, modes=self.query_modes, max_candidates=100)
        inner = HybridContextRetriever(profile=self.profile, authorizer=_ProfiledAuthorizer(query, admission, self.profile),
            index=source_index, embedder=None, admission=admission, source_is_current=loader.source_is_current)
        runtime.context_retriever = _FencedRetriever(inner, query, authority.source_policy, self.provider)
        target = {"action": "retrieval_index_build", "workflow_stream": "host:advisory-index",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.advisory_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "index_request_sha256": self.advisory_digest,
            "dependency_receipts_sha256": index_dependency_digest(authority.source_policy.dependency_receipts())}
        receipt = self.provider.issue_authority_receipt(target, operation_id="advisory-build", operation_sha256=sha("advisory"))
        index = AdvisorySQLiteIndex(Path(self.temp.name) / "advisory.sqlite")
        index.build_receipt = receipt
        locks = Path(self.temp.name) / "advisory-locks"
        locks.mkdir(mode=0o700)
        build_auth = AdvisoryIndexAuthority(self.provider, index, authority.source_policy, receipt, locks,
            source_generation_id=self.generation_id, wire_model_id="fixture-model")
        class Client:
            wire_model_id = "fixture-model"
            profile = self.profile
            calls = []
            def embed_batch(inner, texts, **kwargs):
                inner.calls.append(tuple(texts))
                return tuple((1.0, 0.0, 0.0) for _ in texts)
        client = Client()
        runtime.context_user_managed_mlx, runtime.context_advisory_index = client, index
        runtime.context_advisory_index_builder = AdvisoryIndexBuilder(profile=self.profile, client=client,
            admission=admission, loader=loader, authority=build_auth, source_index=source_index,
            source_generation_id=self.generation_id)
        result = call(runtime, "context_index_build_user_managed", {"request": build})
        self.assertFalse(result["evidence_eligible"])
        self.assertEqual([("approved text",)], client.calls)
        request = {"namespace": self.namespace.__dict__, "generation_id": self.generation_id,
                   "query": "approved", "query_kind": "document"}
        result = call(runtime, "context_retrieve_user_managed", {"request": request})
        self.assertEqual([("approved text",), ("approved",)], client.calls)
        self.assertEqual([self.item.ref.id], [hit["record_id"] for hit in result["hits"]])
        self.assertEqual("unsandboxed_unqualified", result["qualification"])
        self.assertNotIn("source_anchor", result["hits"][0])
        with closing(index._connect()) as db:
            state = db.execute("SELECT semantic_state FROM retrieval_generations WHERE generation_id=?",
                               (result.get("generation_id"),)).fetchone()
            self.assertIsNone(state)  # Query reports the signed source generation.
            self.assertEqual("unavailable", db.execute("SELECT semantic_state FROM retrieval_generations").fetchone()[0])
        client.wire_model_id = "other-model"
        with self.assertRaises(AuthorityError):
            call(runtime, "context_retrieve_user_managed", {"request": request})
        self.assertEqual([("approved text",), ("approved",)], client.calls)
        client.wire_model_id = "fixture-model"
        from ub_execute.context_bundle.partition_retrieval import PartitionedAdvisoryRetriever
        first = runtime.context_retriever
        first.partition_sha256 = "c" * 64
        second = _FencedRetriever(inner, query, authority.source_policy, self.provider)
        second.partition_sha256 = "d" * 64
        runtime.context_partition_retriever = PartitionedAdvisoryRetriever(((first, index), (second, index)), client)
        calls_before = len(client.calls)
        combined = call(runtime, "context_retrieve_partitions_user_managed", {"request": {
            "namespace": self.namespace.__dict__, "query": "approved", "query_kind": "document"}})
        self.assertEqual([self.item.ref.id], [hit["record_id"] for hit in combined["hits"]])
        self.assertEqual(self.item.source_anchor, combined["hits"][0]["source_anchor"])
        self.assertEqual(self.item.ref.to_mapping(), combined["hits"][0]["record_ref"])
        self.assertFalse(combined["evidence_eligible"])
        self.assertEqual(2, len(combined["partitions"]))
        self.assertEqual(calls_before + 1, len(client.calls))
        loader._verified_inputs = lambda: ()
        with self.assertRaises(AuthorityError):
            call(runtime, "context_retrieve_user_managed", {"request": request})
        with self.assertRaises(AuthorityError):
            call(runtime, "context_retrieve_partitions_user_managed", {"request": {
                "namespace": self.namespace.__dict__, "query": "approved", "query_kind": "document"}})
        loader._verified_inputs = lambda: (self.item,)
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-advisory-build")
        with self.assertRaises(AuthorityError):
            call(runtime, "context_retrieve_user_managed", {"request": request})

    def test_advisory_interrupted_build_is_not_published(self):
        from ub_execute.context_bundle.advisory_index import AdvisorySQLiteIndex
        index = AdvisorySQLiteIndex(Path(self.temp.name) / "interrupted-advisory.sqlite")
        operation_id, digest = "interrupted", sha("advisory-request")
        generation = index.begin_fenced(self.namespace, self.profile.sha256, None,
                                        operation_id=operation_id, request_sha256=digest)
        index.bind(generation, self.generation_id, "fixture-model", digest)
        record = RetrievalRecordV1(self.namespace, generation, self.profile.sha256, self.item.ref,
            self.item.source_revision, self.item.source_state, self.item.authority, self.item.source_anchor,
            sha(self.item.text), self.item.text, self.item.exact_keys, (1.0, 0.0, 0.0))
        index.add_batch(generation, [record])
        self.assertEqual("aborted", index.reconcile_fenced_operation(operation_id, digest)["status"])
        with closing(index._connect()) as db:
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM retrieval_active_generation").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM advisory_vectors").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM advisory_metadata").fetchone()[0])

    @unittest.skipUnless(os.environ.get("SPEC_RELAY_LIVE_MLX_TEST") == "1", "Live MLX test is opt-in.")
    def test_live_mlx_with_signed_host_and_lexical_generation(self):
        from ub_execute.context_bundle.index_sources import RepositoryIndexSourceLoader
        from ub_execute.context_bundle.host_index import _FencedRetriever, _ProfiledAuthorizer
        from ub_execute.context_bundle.rapid_mlx import UserManagedRapidMlxClient
        from ub_execute.context_bundle.retrieval import AuthorizedIndexBuilder, HybridContextRetriever
        from ub_execute.runtime import Runtime
        from ub_execute.tools import call

        key_path = os.environ["SPEC_RELAY_LIVE_MLX_KEY_PATH"]
        wire_model_id = os.environ["SPEC_RELAY_LIVE_MLX_WIRE_MODEL_ID"]
        authority, index, _, _, profile_receipt = self._build_fence("lexical")
        loader = object.__new__(RepositoryIndexSourceLoader)
        loader.namespace, loader.source_policy = self.namespace, authority.source_policy
        # The fixture supplies a frozen source. Separate tests cover baseline replay.
        loader._verified_inputs = lambda: (self.item,)
        admission = LocalProfileAdmission(self.provider, profile_receipt)
        builder = AuthorizedIndexBuilder(profile=self.profile, embedder=None, admission=admission,
            input_authority=loader, writer=index, source_loader=loader, build_authorizer=authority, lexical_only=True)
        runtime = Runtime(Path(self.temp.name) / "live-mlx-runtime")
        runtime.context_index_builder = builder
        built = call(runtime, "context_index_build", {"request": {"namespace": self.namespace.__dict__,
            "source_refs": [self.item.ref.to_mapping()], "expected_active_generation": None}})
        self.assertEqual(self.generation_id, built["generation_id"])
        target = {"action": "retrieval_query", "workflow_stream": "host:query",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.query_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "query_policy_sha256": self.query_digest}
        receipt = self.provider.issue_authority_receipt(target, operation_id="live-query", operation_sha256=sha("query"))
        query = LocalRetrievalAuthorizer(self.provider, receipt, namespace=self.namespace,
            generation_id=self.generation_id, profile=self.profile, modes=self.query_modes, max_candidates=100)
        inner = HybridContextRetriever(profile=self.profile, authorizer=_ProfiledAuthorizer(query, admission, self.profile),
            index=index, embedder=None, admission=admission, source_is_current=loader.source_is_current)
        runtime.context_retriever = _FencedRetriever(inner, query, authority.source_policy, self.provider)
        runtime.context_user_managed_mlx = UserManagedRapidMlxClient(self.profile,
            api_key_path=key_path, wire_model_id=wire_model_id)
        request = {"namespace": self.namespace.__dict__, "generation_id": self.generation_id,
                   "query": "approved", "query_kind": "document"}
        result = call(runtime, "context_retrieve_user_managed", {"request": request})
        self.assertEqual("unsandboxed_unqualified", result["qualification"])
        self.assertFalse(result["evidence_eligible"])
        self.assertEqual([self.item.ref.id], [row["record_id"] for row in result["hits"]])
        self.assertEqual(self.item.text, result["hits"][0]["text"])
        self.assertTrue(-1.0001 <= result["hits"][0]["score"] <= 1.0001)
        with self.assertRaises(AuthorityError):
            runtime.context_retrieve({**request, "require_semantic": True})

        from types import SimpleNamespace
        from unittest.mock import patch
        from ub_execute.context_bundle.advisory_index import AdvisoryIndexAuthority, AdvisoryIndexBuilder, AdvisorySQLiteIndex
        loader.source_budget = SimpleNamespace(max_sources=10)
        target = {"action": "retrieval_index_build", "workflow_stream": "host:live-advisory-index",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.advisory_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "index_request_sha256": self.advisory_digest,
            "dependency_receipts_sha256": index_dependency_digest(authority.source_policy.dependency_receipts())}
        build_receipt = self.provider.issue_authority_receipt(target, operation_id="live-advisory-build",
                                                               operation_sha256=sha("live-advisory"))
        advisory_path = Path(self.temp.name) / "live-advisory.sqlite"
        advisory_index = AdvisorySQLiteIndex(advisory_path)
        advisory_index.build_receipt = build_receipt
        locks = Path(self.temp.name) / "live-advisory-locks"
        locks.mkdir(mode=0o700)
        build_authority = AdvisoryIndexAuthority(self.provider, advisory_index, authority.source_policy,
            build_receipt, locks, source_generation_id=self.generation_id, wire_model_id=wire_model_id)
        runtime.context_advisory_index_builder = AdvisoryIndexBuilder(profile=self.profile,
            client=runtime.context_user_managed_mlx, admission=admission, loader=loader, authority=build_authority,
            source_index=index, source_generation_id=self.generation_id)
        build_request = {"namespace": self.namespace.__dict__, "source_refs": [self.item.ref.to_mapping()],
                         "expected_active_generation": None}
        with patch.object(runtime.context_user_managed_mlx, "embed_batch",
                          wraps=runtime.context_user_managed_mlx.embed_batch) as embedding:
            built = call(runtime, "context_index_build_user_managed", {"request": build_request})
            self.assertFalse(built["evidence_eligible"])
            self.assertEqual(1, embedding.call_count)
            self.assertEqual([self.item.text], embedding.call_args.args[0])
            # Reopen the database before the query to prove that vectors persist.
            runtime.context_advisory_index = AdvisorySQLiteIndex(advisory_path)
            runtime.context_advisory_index.build_receipt = build_receipt
            result = call(runtime, "context_retrieve_user_managed", {"request": request})
            self.assertEqual(2, embedding.call_count)
            self.assertEqual([request["query"]], embedding.call_args.args[0])
            self.assertEqual([self.item.ref.id], [row["record_id"] for row in result["hits"]])
            self.assertEqual("unsandboxed_unqualified", result["qualification"])
            self.assertFalse(result["evidence_eligible"])
            self.assertTrue(-1.0001 <= result["hits"][0]["score"] <= 1.0001)
            from ub_execute.context_bundle.partition_retrieval import PartitionedAdvisoryRetriever
            first = runtime.context_retriever
            first.partition_sha256 = "c" * 64
            second = _FencedRetriever(inner, query, authority.source_policy, self.provider)
            second.partition_sha256 = "d" * 64
            runtime.context_partition_retriever = PartitionedAdvisoryRetriever(
                ((first, runtime.context_advisory_index), (second, runtime.context_advisory_index)),
                runtime.context_user_managed_mlx)
            combined = call(runtime, "context_retrieve_partitions_user_managed", {"request": {
                "namespace": self.namespace.__dict__, "query": "approved", "query_kind": "document"}})
            self.assertEqual(3, embedding.call_count)
            self.assertEqual([self.item.ref.id], [row["record_id"] for row in combined["hits"]])
            self.assertFalse(combined["repository_complete"])
            self.assertFalse(combined["evidence_eligible"])
        with closing(advisory_index._connect()) as db:
            self.assertEqual("unavailable", db.execute("SELECT semantic_state FROM retrieval_generations").fetchone()[0])
        with self.assertRaises(AuthorityError):
            runtime.context_retrieve({**request, "require_semantic": True})

    def test_query_authorizer_requires_current_exact_signed_host_policy(self):
        target = {"action": "retrieval_query", "workflow_stream": "host:query",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.query_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "query_policy_sha256": self.query_digest}
        receipt = self.provider.issue_authority_receipt(target, operation_id="query-policy", operation_sha256=sha("query"))
        authorizer = LocalRetrievalAuthorizer(self.provider, receipt, namespace=self.namespace,
            generation_id=self.generation_id, profile=self.profile, modes=("exact", "fts5"), max_candidates=100)
        request = RetrievalRequestV1(self.namespace, self.generation_id, "approved", "document")
        permit = authorizer.authorize(request)
        self.assertEqual(frozenset({"exact", "fts5"}), permit.allowed_modes)
        self.assertEqual(100, permit.max_candidates)
        from ub_execute.context_bundle.contracts import CheckCatalog
        from ub_execute.context_bundle.host_config import compose_host_runtime
        root = Path(self.temp.name)
        config = {"version": 1, "socket_path": str(root / "host.sock"),
            "host_public_key_path": str(self.host.public_key_path),
            "host_public_key_sha256": hashlib.sha256(self.host.public_key_path.read_bytes()).hexdigest(),
            "openssl_path": str(self.openssl), "openssl_sha256": hashlib.sha256(self.openssl.read_bytes()).hexdigest(),
            "check_catalog": [], "check_catalog_sha256": CheckCatalog(()).content_sha256,
            "retrieval_query": {"namespace": self.namespace.__dict__, "generation_id": self.generation_id,
                "profile": self.profile.__dict__, "modes": ["exact", "fts5"], "max_candidates": 100, "receipt": receipt}}
        config_path = root / "query-host.json"
        config_path.write_text(json.dumps(config))
        config_path.chmod(0o600)
        runtime = compose_host_runtime(root / "runtime", False, config_path=config_path,
                                       config_sha256=hashlib.sha256(config_path.read_bytes()).hexdigest())
        self.assertEqual(100, runtime.context_retrieval_authorizer.authorize(request).max_candidates)
        self.assertIsNone(runtime.context_retriever)
        self.assertIsNone(runtime.context_index_builder)
        profile_target = {"action": "retrieval_profile_admission", "workflow_stream": "host:profile",
            "policy_sha256": self.policy.policy_sha256, "scope": ["retrieval:profile:" + self.profile.sha256],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "profile_sha256": self.profile.sha256}
        profile_receipt = self.provider.issue_authority_receipt(profile_target, operation_id="query-profile", operation_sha256=sha("query-profile"))
        from ub_execute.context_bundle.identity import CanonicalRecord
        baseline_record = CanonicalRecord("unretained-baseline", 1, "repository_baseline", 1, {"manifest": {}})
        config["source_retrieval"] = {"baseline": {"record": {"id": baseline_record.id,
            "revision": baseline_record.revision, "kind": baseline_record.kind, "schema_version": 1,
            "body": {}, "content_sha256": baseline_record.content_sha256},
            "manifest": {"digest": self.artifact_ref.digest, "media_type": self.artifact_ref.media_type,
                         "byte_length": self.artifact_ref.byte_length},
            "repository_root": str(root), "object_format": "sha1", "head_commit": "fixture",
            "tree_sha256": sha("tree"), "entry_count": 0, "excluded": [], "unsupported_capabilities": []},
            "artifact_budget": {"budget_id": "fixture-budget", "policy_sha256": self.policy.policy_sha256,
                                "byte_ceiling": 1024, "profile_scope": "fixture-profile"},
            "source_budget": {}, "planning_stream": "planning:one", "history_stream": "runtime:one",
            "source_receipts": {}, "approval_receipts": [profile_receipt], "profile_receipt": profile_receipt,
            "classification_contexts": {}, "policy_sha256": self.policy.policy_sha256}
        config["source_retrieval"]["baseline"]["record"]["body"] = {"manifest": {}}
        config_path.write_text(json.dumps(config))
        runtime = compose_host_runtime(root / "runtime-sources", False, config_path=config_path,
                                       config_sha256=hashlib.sha256(config_path.read_bytes()).hexdigest())
        self.assertIsNotNone(runtime.context_retriever)
        indexed = RetrievalRecordV1(self.namespace, self.generation_id, self.profile.sha256, self.item.ref,
            self.item.source_revision, self.item.source_state, self.item.authority, self.item.source_anchor,
            hashlib.sha256(self.item.text.encode()).hexdigest(), self.item.text)
        self.assertFalse(runtime.context_retrieval_source_is_current(indexed))
        from ub_execute.context_bundle.host_index import _FencedRetriever
        provider = self.provider
        class SourcePolicy:
            def dependency_receipts(inner): return ()
        class TestSearch:
            def search(inner, current, *, cancellation):
                with self.assertRaises(AuthorityError):
                    provider.revoke_receipt(receipt["receipt_id"], operation_id="blocked-query-revoke")
                return "fixture result"
        fenced = _FencedRetriever(TestSearch(), authorizer, SourcePolicy(), self.provider)
        self.assertEqual("fixture result", fenced.search(request))
        from dataclasses import replace
        with self.assertRaises(AuthorityError):
            authorizer.authorize(replace(request, generation_id="another-generation"))
        forged = dict(receipt, signature="invalid")
        with self.assertRaises(AuthorityError):
            LocalRetrievalAuthorizer(self.provider, forged, namespace=self.namespace,
                generation_id=self.generation_id, profile=self.profile,
                modes=("exact", "fts5"), max_candidates=100).authorize(request)
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-query")
        with self.assertRaises(AuthorityError):
            authorizer.authorize(request)

    def issue(self, kind, digest, operation):
        scope = capability_scope(kind, digest)
        target = {"action": "retrieval_source_read", "workflow_stream": "host:retrieval-source",
            "policy_sha256": self.policy.policy_sha256, "scope": [scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "source_scope_sha256": digest, "source_scope_kind": kind}
        return self.provider.issue_authority_receipt(target, operation_id=operation, operation_sha256=sha(operation))

    def test_signed_source_set_is_exact_and_revocable(self):
        receipt = self.issue("source_set", self.source_set_digest, "source-set")
        source_policy = LocalSourceReadPolicy(self.provider, {self.source_set_scope: receipt},
            source_sets={self.source_set_digest: self.source_set_members})
        from unittest.mock import patch
        with patch.object(source_policy, "_require", wraps=source_policy._require) as checked:
            source_policy.require_indexable_batch((self.item, self.other_item))
            self.assertEqual(1, checked.call_count)
        with self.assertRaises(AuthorityError):
            source_policy.require_indexable(replace(self.item, text="changed text"))
        with self.assertRaises(AuthorityError):
            LocalSourceReadPolicy(self.provider, {self.source_set_scope: receipt},
                                  source_sets={self.source_set_digest: [self.source_digest]})
        with self.assertRaises(ValidationError):
            index_source_set_digest([self.source_digest, self.source_digest])
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-source-set")
        with self.assertRaises(AuthorityError):
            source_policy.require_indexable(self.item)

    @unittest.skipUnless(os.environ.get("SPEC_RELAY_FULL_REPO_TEST") == "1", "Full repository test is opt-in.")
    def test_full_repository_chunk_permissions(self):
        receipt = self.issue("source_set", self.full_repo_digest, "full-repository-source-set")
        source_policy = LocalSourceReadPolicy(self.provider, {self.full_repo_scope: receipt},
            source_sets={self.full_repo_digest: self.full_repo_members})
        self.assertGreater(len(self.full_repo_items), 1)
        source_policy.require_indexable_batch(self.full_repo_items)
        changed = replace(self.full_repo_items[0], text=self.full_repo_items[0].text + "changed")
        with self.assertRaises(AuthorityError):
            source_policy.require_indexable(changed)
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-full-repository-set")
        with self.assertRaises(AuthorityError):
            source_policy.require_indexable_batch(self.full_repo_items)

    @unittest.skipUnless(os.environ.get("SPEC_RELAY_FULL_REPO_TEST") == "1", "Full repository test is opt-in.")
    def test_full_repository_signed_lexical_build(self):
        from ub_execute.context_bundle.index_sources import RepositoryIndexSourceLoader
        from ub_execute.context_bundle.retrieval import AuthorizedIndexBuilder
        authority, index, _, _, profile_receipt = self._build_fence("lexical", grouped=True)
        loader = object.__new__(RepositoryIndexSourceLoader)
        loader.namespace, loader.source_policy = self.namespace, authority.source_policy
        loader._verified_inputs = lambda: self.full_repo_items
        admission = LocalProfileAdmission(self.provider, profile_receipt)
        builder = AuthorizedIndexBuilder(profile=self.profile, embedder=None, admission=admission,
            input_authority=loader, writer=index, source_loader=loader, build_authorizer=authority, lexical_only=True)
        generation = builder.build(self.request)
        with closing(index._connect()) as db:
            self.assertEqual(len(self.full_repo_items), db.execute(
                "SELECT COUNT(*) FROM retrieval_records WHERE generation_id=?", (generation,)).fetchone()[0])

    @unittest.skipUnless(os.environ.get("SPEC_RELAY_FULL_LIVE_MLX_TEST") == "1", "Full live MLX test is opt-in.")
    def test_full_repository_live_mlx_index(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.advisory_index import AdvisoryIndexAuthority, AdvisoryIndexBuilder, AdvisorySQLiteIndex
        from ub_execute.context_bundle.host_index import _FencedRetriever, _ProfiledAuthorizer
        from ub_execute.context_bundle.index_sources import RepositoryIndexSourceLoader
        from ub_execute.context_bundle.rapid_mlx import UserManagedRapidMlxClient
        from ub_execute.context_bundle.retrieval import AuthorizedIndexBuilder, HybridContextRetriever

        authority, source_index, _, _, profile_receipt = self._build_fence("lexical", grouped=True)
        loader = object.__new__(RepositoryIndexSourceLoader)
        loader.namespace, loader.source_policy = self.namespace, authority.source_policy
        loader.source_budget = SimpleNamespace(max_sources=4096)
        loader._verified_inputs = lambda: self.full_repo_items
        admission = LocalProfileAdmission(self.provider, profile_receipt)
        lexical = AuthorizedIndexBuilder(profile=self.profile, embedder=None, admission=admission,
            input_authority=loader, writer=source_index, source_loader=loader, build_authorizer=authority, lexical_only=True)
        self.assertEqual(self.generation_id, lexical.build(self.request))
        print(f"Indexed {len(self.full_repo_items)} lexical chunks; starting embeddings.", flush=True)
        target = {"action": "retrieval_index_build", "workflow_stream": "host:full-advisory-index",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.advisory_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "index_request_sha256": self.advisory_digest,
            "dependency_receipts_sha256": index_dependency_digest(authority.source_policy.dependency_receipts())}
        receipt = self.provider.issue_authority_receipt(target, operation_id="full-advisory-build",
                                                        operation_sha256=sha("full-advisory"))
        advisory = AdvisorySQLiteIndex(Path(self.temp.name) / "full-advisory.sqlite")
        advisory.build_receipt = receipt
        locks = Path(self.temp.name) / "full-advisory-locks"
        locks.mkdir(mode=0o700)
        model = os.environ["SPEC_RELAY_LIVE_MLX_WIRE_MODEL_ID"]
        client = UserManagedRapidMlxClient(self.profile, api_key_path=os.environ["SPEC_RELAY_LIVE_MLX_KEY_PATH"],
                                          wire_model_id=model)
        build_authority = AdvisoryIndexAuthority(self.provider, advisory, authority.source_policy, receipt, locks,
            source_generation_id=self.generation_id, wire_model_id=model)
        builder = AdvisoryIndexBuilder(profile=self.profile, client=client, admission=admission, loader=loader,
            authority=build_authority, source_index=source_index, source_generation_id=self.generation_id)
        from unittest.mock import patch
        original = client.embed_batch
        progress = {"count": 0}
        def embed(texts, **kwargs):
            result = original(texts, **kwargs)
            progress["count"] += len(texts)
            if progress["count"] % 256 == 0:
                print(f"Embedded {progress['count']} of {len(self.full_repo_items)} chunks.", flush=True)
            return result
        with patch.object(client, "embed_batch", side_effect=embed):
            generation = builder.build(self.request)
        with closing(advisory._connect()) as db:
            self.assertEqual(len(self.full_repo_items), db.execute(
                "SELECT COUNT(*) FROM advisory_vectors WHERE generation_id=?", (generation,)).fetchone()[0])
        query_target = {"action": "retrieval_query", "workflow_stream": "host:query",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.query_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "query_policy_sha256": self.query_digest}
        query_receipt = self.provider.issue_authority_receipt(query_target, operation_id="full-query",
                                                              operation_sha256=sha("full-query"))
        query = LocalRetrievalAuthorizer(self.provider, query_receipt, namespace=self.namespace,
            generation_id=self.generation_id, profile=self.profile, modes=self.query_modes, max_candidates=100)
        inner = HybridContextRetriever(profile=self.profile, authorizer=_ProfiledAuthorizer(query, admission, self.profile),
            index=source_index, embedder=None, admission=admission, source_is_current=loader.source_is_current)
        inner.sources_are_current = loader.sources_are_current
        retriever = _FencedRetriever(inner, query, authority.source_policy, self.provider)
        if self._testMethodName == "test_spark_partition_live_mlx_index":
            retriever.partition_sha256 = sha("spark-fixture-partition")
        request = RetrievalRequestV1(self.namespace, self.generation_id, "repository chunk authorization", "code")
        result = retriever.search_user_managed(request, client, advisory)
        self.assertEqual("unsandboxed_unqualified", result["qualification"])
        self.assertFalse(result["evidence_eligible"])
        self.assertTrue(result["hits"])
        if self._testMethodName == "test_spark_partition_live_mlx_index":
            self.assertFalse(result["repository_complete"])

    @unittest.skipUnless(os.environ.get("SPEC_RELAY_SPARK_PARTITION_TEST") == "1", "Spark partition test is opt-in.")
    def test_spark_partition_live_mlx_index(self):
        self.test_full_repository_live_mlx_index()

    def test_source_set_receipt_is_fenced_during_index_build(self):
        authority, _, group_receipt, _, _ = self._build_fence("grouped", grouped=True)
        with self.assertRaisesRegex(AuthorityError, "did not produce a committed outcome"):
            with authority.authorize_index(self.request, self.profile) as lease:
                self.assertTrue(lease.check(self.request, self.profile))
                authority.source_policy.require_indexable(self.item)
                with self.assertRaises(AuthorityError):
                    self.provider.revoke_receipt(group_receipt["receipt_id"], operation_id="revoke-held-set")
        self.provider.revoke_receipt(group_receipt["receipt_id"], operation_id="revoke-released-set")
        with self.assertRaises(AuthorityError):
            authority.source_policy.require_indexable(self.item)

    def test_signed_set_builds_exact_sources(self):
        from ub_execute.context_bundle.index_sources import RepositoryIndexSourceLoader
        from ub_execute.context_bundle.retrieval import AuthorizedIndexBuilder
        authority, index, receipt, _, profile_receipt = self._build_fence("lexical", grouped=True)
        loader = object.__new__(RepositoryIndexSourceLoader)
        loader.namespace, loader.source_policy = self.namespace, authority.source_policy
        loader._verified_inputs = lambda: (self.item, self.other_item)
        admission = LocalProfileAdmission(self.provider, profile_receipt)
        builder = AuthorizedIndexBuilder(profile=self.profile, embedder=None, admission=admission,
            input_authority=loader, writer=index, source_loader=loader, build_authorizer=authority, lexical_only=True)
        generation = builder.build(self.request)
        with closing(index._connect()) as db:
            self.assertEqual(2, db.execute("SELECT COUNT(*) FROM retrieval_records WHERE generation_id=?",
                                           (generation,)).fetchone()[0])
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-built-set")
        with self.assertRaises(AuthorityError):
            loader.require_indexable(self.item)

    def _build_fence(self, label, grouped=False):
        view = self.issue("view", self.view_digest, label + "-view")
        source = self.issue("source_set" if grouped else "source",
                            self.source_set_digest if grouped else self.source_digest, label + "-source")
        def simple(action, scope, operation, **fields):
            target = {"action": action, "workflow_stream": "host:test", "policy_sha256": self.policy.policy_sha256,
                "scope": [scope], "expected_parent_revision": 0, "expected_state_head_sha256": None,
                "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
                **fields}
            return self.provider.issue_authority_receipt(target, operation_id=operation, operation_sha256=sha(operation))
        frozen = simple("planning_freeze", "planning:freeze", label + "-frozen")
        approved = simple("source_approval", "source:approve", label + "-approved")
        profile_receipt = simple("retrieval_profile_admission", "retrieval:profile:" + self.profile.sha256,
                                 label + "-profile", profile_sha256=self.profile.sha256)
        source_policy = LocalSourceReadPolicy(self.provider,
            {self.view_scope: view, self.source_set_scope if grouped else self.source_scope: source},
            approval_receipts=(frozen, approved, profile_receipt),
            source_sets={self.source_set_digest: self.source_set_members} if grouped else None)
        deps = source_policy.dependency_receipts()
        lexical = label == "lexical"
        index_digest = self.lexical_index_digest if lexical else self.index_digest
        target = {"action": "retrieval_index_build", "workflow_stream": "host:index",
            "policy_sha256": self.policy.policy_sha256, "scope": ["retrieval:index:" + index_digest],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "index_request_sha256": index_digest, "dependency_receipts_sha256": index_dependency_digest(deps)}
        receipt = self.provider.issue_authority_receipt(target, operation_id=label + "-build", operation_sha256=sha(label))
        index = SQLiteRetrievalIndex(Path(self.temp.name) / (label + "-index.sqlite"))
        locks = Path(self.temp.name) / (label + "-locks")
        locks.mkdir(mode=0o700)
        return LocalIndexBuildAuthority(self.provider, index, source_policy, receipt, locks, lexical_only=lexical), index, source, approved, profile_receipt

    @unittest.skipUnless(sys.platform == "darwin" and platform.machine() == "arm64", "The candidate requires macOS arm64.")
    def test_engine_launch_evidence_requires_two_current_exact_host_receipts(self):
        def issue_engine(action, scope, op, qualification_id):
            target = {"action": action, "workflow_stream": "host:engine", "policy_sha256": self.policy.policy_sha256,
                "scope": [scope], "expected_parent_revision": 0, "expected_state_head_sha256": None,
                "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
                "engine_spec_sha256": self.engine_spec.sha256,
                "qualification_report_sha256": self.engine_spec.qualification_report_sha256,
                "qualification_receipt_id": qualification_id, "qualification_status": "passed"}
            return self.provider.issue_authority_receipt(target, operation_id=op, operation_sha256=sha(op))
        qualification = issue_engine("retrieval_engine_qualification", self.qualification_scope, "qualification", None)
        launch = issue_engine("retrieval_engine_launch", self.engine_scope, "launch", qualification["receipt_id"])
        result = verify_engine_launch(self.provider, self.engine_spec, qualification, launch)
        self.assertEqual(self.engine_spec.sha256, result.spec_sha256)
        from dataclasses import replace
        with self.assertRaises(AuthorityError):
            verify_engine_launch(self.provider, replace(self.engine_spec, port=12346), qualification, launch)
        altered = {**qualification, "target": {**qualification["target"], "qualification_status": "pending"}}
        with self.assertRaises(AuthorityError):
            verify_engine_launch(self.provider, self.engine_spec, altered, launch)
        self.provider.revoke_receipt(qualification["receipt_id"], operation_id="revoke-qualification")
        with self.assertRaises(AuthorityError):
            verify_engine_launch(self.provider, self.engine_spec, qualification, launch)

    @unittest.skipUnless(sys.platform == "darwin" and platform.machine() == "arm64", "The candidate requires macOS arm64.")
    def test_engine_fence_holds_signed_dependencies_and_generation(self):
        def issue_engine(action, scope, op, qualification_id):
            target = {"action": action, "workflow_stream": "host:engine", "policy_sha256": self.policy.policy_sha256,
                "scope": [scope], "expected_parent_revision": 0, "expected_state_head_sha256": None,
                "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
                "engine_spec_sha256": self.engine_spec.sha256,
                "qualification_report_sha256": self.engine_spec.qualification_report_sha256,
                "qualification_receipt_id": qualification_id, "qualification_status": "passed"}
            return self.provider.issue_authority_receipt(target, operation_id=op, operation_sha256=sha(op))
        qualification = issue_engine("retrieval_engine_qualification", self.qualification_scope, "qualification", None)
        launch = issue_engine("retrieval_engine_launch", self.engine_scope, "launch", qualification["receipt_id"])
        profile_target = {"action": "retrieval_profile_admission", "workflow_stream": "host:engine",
            "policy_sha256": self.policy.policy_sha256, "scope": ["retrieval:profile:" + self.profile.sha256],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "profile_sha256": self.profile.sha256}
        profile_receipt = self.provider.issue_authority_receipt(profile_target, operation_id="engine-profile", operation_sha256=sha("engine-profile"))
        deps = sorted((qualification, launch, profile_receipt), key=lambda item: item["receipt_id"])
        target = {"action": "retrieval_engine_run", "workflow_stream": "host:engine",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.engine_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "engine_spec_sha256": self.engine_spec.sha256, "supervisor_generation": 1,
            "retrieval_profile_sha256": self.profile.sha256, "dependency_receipts_sha256": index_dependency_digest(deps),
            "engine_run_id": "synthetic-engine-run", "restart_limit": self.engine_spec.restart_limit}
        run = self.provider.issue_authority_receipt(target, operation_id="engine-run", operation_sha256=sha("engine-run"))
        from dataclasses import replace
        with self.assertRaises(AuthorityError):
            with EngineRunFence(self.provider, self.engine_spec, qualification, launch, run, generation=1,
                    profile=replace(self.profile, profile_id="different"), profile_receipt=profile_receipt): pass
        with self.assertRaises(AuthorityError):
            with EngineRunFence(self.provider, self.engine_spec, qualification, launch, run, generation=2, profile=self.profile, profile_receipt=profile_receipt): pass
        forged = {**launch, "signature": "A" * len(launch["signature"])}
        with self.assertRaises(AuthorityError):
            with EngineRunFence(self.provider, self.engine_spec, qualification, forged, run, generation=1, profile=self.profile, profile_receipt=profile_receipt): pass
        native = os.environ.get("UB_NATIVE_LEASE_CHECK")
        saved_lease = None
        with EngineRunFence(self.provider, self.engine_spec, qualification, launch, run, generation=1, profile=self.profile, profile_receipt=profile_receipt) as fence:
            self.assertTrue(fence.check())
            if native:
                der = subprocess.check_output([str(self.openssl), "pkey", "-pubin", "-in", str(self.host.public_key_path), "-outform", "DER"])
                public_key = der[-32:].hex()
                saved_lease = dict(fence.lease)
                def check_native(key=public_key, generation="1", lease=None, profile_sha=None):
                    result = subprocess.run([native, str(self.provider.socket_path), key, self.engine_spec.sha256,
                        self.engine_spec.qualification_report_sha256, profile_sha or self.profile.sha256,
                        "synthetic-engine-run", str(self.engine_spec.restart_limit), self.engine_spec.native_library_sha256, generation],
                        input=json.dumps(saved_lease if lease is None else lease).encode(), capture_output=True)
                    check_native.last_error = result.stderr.decode()
                    return result.returncode
                self.assertEqual(0, check_native(), check_native.last_error)
                self.assertNotEqual(0, check_native(key="00" * 32))
                self.assertNotEqual(0, check_native(generation="2"))
                self.assertNotEqual(0, check_native(profile_sha="0" * 64))
                forged_lease = {**saved_lease, "signature": "A" * len(saved_lease["signature"])}
                self.assertNotEqual(0, check_native(lease=forged_lease))
                replacement = issue_engine("retrieval_engine_qualification", self.qualification_scope, "other-qualification", None)
                with sqlite3.connect(Path(self.temp.name) / "host.sqlite") as db:
                    db.execute("UPDATE local_authority_operation_dependencies SET receipt_id=? WHERE operation_id=? AND receipt_id=?",
                               (replacement["receipt_id"], "engine-run", qualification["receipt_id"]))
                try:
                    self.assertNotEqual(0, check_native())
                finally:
                    with sqlite3.connect(Path(self.temp.name) / "host.sqlite") as db:
                        db.execute("UPDATE local_authority_operation_dependencies SET receipt_id=? WHERE operation_id=? AND receipt_id=?",
                                   (qualification["receipt_id"], "engine-run", replacement["receipt_id"]))
                self.assertEqual(0, check_native())
                candidate_check = os.environ.get("UB_NATIVE_CANDIDATE_CHECK")
                if candidate_check:
                    def check_candidate(spec, library_sha=None):
                        return subprocess.run([candidate_check, str(self.provider.socket_path), public_key,
                            self.engine_spec.sha256, self.engine_spec.qualification_report_sha256, self.profile.sha256,
                            "synthetic-engine-run", str(self.engine_spec.restart_limit), library_sha or self.engine_spec.native_library_sha256, "1"],
                            input=json.dumps({"lease": saved_lease, "spec": spec}).encode(), capture_output=True)
                    correct = check_candidate(self.engine_spec.__dict__)
                    self.assertEqual(0, correct.returncode, correct.stderr.decode())
                    changed = {**self.engine_spec.__dict__, "port": 12346}
                    self.assertNotEqual(0, check_candidate(changed).returncode)
                    self.assertNotEqual(0, check_candidate(self.engine_spec.__dict__, library_sha="0" * 64).returncode)
                    changed_guard = {**self.engine_spec.__dict__, "guard_executable_sha256": "0" * 64}
                    self.assertNotEqual(0, check_candidate(changed_guard).returncode)
            for item in (qualification, launch, profile_receipt, run):
                with self.assertRaises(AuthorityError):
                    self.provider.revoke_receipt(item["receipt_id"], operation_id="held-" + item["operation_id"])
            from unittest.mock import patch
            base_time = time.time()
            initial = dict(fence.lease)
            with patch("ub_execute.context_bundle.local_authority.time.time", return_value=base_time + 11):
                first = fence.renew()
                self.assertTrue(self.provider.check_operation_lease(initial))
                self.assertTrue(self.provider.check_operation_lease(first))
            with patch("ub_execute.context_bundle.local_authority.time.time", return_value=base_time + 22):
                second = fence.renew()
                self.assertTrue(self.provider.check_operation_lease(first))
                self.assertTrue(self.provider.check_operation_lease(second))
            with patch("ub_execute.context_bundle.local_authority.time.time", return_value=base_time + 31):
                self.assertFalse(self.provider.check_operation_lease(initial))
                self.assertTrue(self.provider.check_operation_lease(second))
                with self.assertRaises(AuthorityError): self.provider.renew_engine_lease(initial)
                with self.assertRaises(AuthorityError):
                    self.provider.revoke_receipt(qualification["receipt_id"], operation_id="renewed-held-revoke")
            native_claim = os.environ.get("UB_NATIVE_CLAIM_CHECK")
            if native_claim:
                command = [native_claim, str(self.provider.socket_path), public_key, self.engine_spec.sha256,
                           self.engine_spec.qualification_report_sha256, self.profile.sha256,
                           "synthetic-engine-run", str(self.engine_spec.restart_limit), self.engine_spec.native_library_sha256, "1"]
                claimed = subprocess.run(command, input=json.dumps(fence.lease).encode(), capture_output=True)
                self.assertEqual(0, claimed.returncode, claimed.stderr.decode())
            else:
                claim = self.provider._call("engine.claim_start", {"lease": fence.lease, "challenge": "a" * 64})
                self.assertTrue(claim["claimed"])
            with self.assertRaises(AuthorityError):
                self.provider._call("engine.claim_start", {"lease": fence.lease, "challenge": "b" * 64})
            self.service.close()
            root = Path(self.temp.name)
            self.service = UnixAuthorityService(root / "host.sock", root / "host.sqlite", signer=self.host,
                bootstrap_verifier=self.bootstrap, bootstrap_policy=self.policy).start()
            self.addCleanup(self.service.close)
            with self.assertRaises(AuthorityError):
                self.provider._call("engine.claim_start", {"lease": fence.lease, "challenge": "c" * 64})
            if native_claim:
                replayed = subprocess.run(command, input=json.dumps(fence.lease).encode(), capture_output=True)
                self.assertNotEqual(0, replayed.returncode)
            renewal_check = os.environ.get("UB_NATIVE_RENEWAL_CHECK")
            if native and renewal_check:
                def check_renewal(renewed):
                    return subprocess.run([renewal_check, str(self.provider.socket_path), public_key,
                        self.engine_spec.sha256, self.engine_spec.qualification_report_sha256, self.profile.sha256,
                            "synthetic-engine-run", str(self.engine_spec.restart_limit), self.engine_spec.native_library_sha256, "1"],
                        input=json.dumps({"initial": initial, "renewed": renewed}).encode(), capture_output=True)
                valid = check_renewal(second)
                self.assertEqual(0, valid.returncode, valid.stderr.decode())
                altered = {**second, "operation_id": "different-operation"}
                self.assertNotEqual(0, check_renewal(altered).returncode)
        if native:
            self.assertNotEqual(0, check_native())
        next_target = {**target, "supervisor_generation": 2}
        next_run = self.provider.issue_authority_receipt(next_target, operation_id="engine-run-next", operation_sha256=sha("engine-run-next"))
        with EngineRunFence(self.provider, self.engine_spec, qualification, launch, next_run, generation=2,
                            profile=self.profile, profile_receipt=profile_receipt) as next_fence:
            with self.assertRaises(AuthorityError):
                self.provider._call("engine.claim_start", {"lease": next_fence.lease, "challenge": "d" * 64})
        replacement_target = {**target, "engine_run_id": "new-session-run"}
        replacement_run = self.provider.issue_authority_receipt(replacement_target, operation_id="engine-run-new-session",
                                                                operation_sha256=sha("engine-run-new-session"))
        with EngineRunFence(self.provider, self.engine_spec, qualification, launch, replacement_run, generation=1,
                            profile=self.profile, profile_receipt=profile_receipt) as replacement_fence:
            with self.assertRaises(AuthorityError):
                self.provider._call("engine.claim_start", {"lease": replacement_fence.lease, "challenge": "e" * 64})
        later_run = self.provider.issue_authority_receipt(target, operation_id="engine-run-expiry", operation_sha256=sha("engine-run-expiry"))
        from unittest.mock import patch
        with self.assertRaises(AuthorityError):
            with EngineRunFence(self.provider, self.engine_spec, qualification, launch, later_run, generation=1, profile=self.profile, profile_receipt=profile_receipt) as fence:
                future = time.time() + 31
                with patch("ub_execute.context_bundle.local_authority.time.time", return_value=future):
                    self.assertFalse(fence.check())
                    self.provider.revoke_receipt(profile_receipt["receipt_id"], operation_id="revoke-engine-profile")
        with self.assertRaises(AuthorityError):
            with EngineRunFence(self.provider, self.engine_spec, qualification, launch, run, generation=1, profile=self.profile, profile_receipt=profile_receipt): pass

    def test_index_lease_fences_receipt_revocation_during_publication(self):
        authority, index, source, approved, profile_receipt = self._build_fence("publish")
        admission = LocalProfileAdmission(self.provider, profile_receipt)
        admission.require_admitted(self.profile, "pending")
        with authority.authorize_index(self.request, self.profile) as lease:
            generation = index.begin_fenced(self.namespace, self.profile.sha256, None,
                operation_id=lease.operation_binding[0], request_sha256=lease.operation_binding[1])
            record = RetrievalRecordV1(self.namespace, generation, self.profile.sha256, self.item.ref,
                self.item.source_revision, self.item.source_state, self.item.authority, self.item.source_anchor,
                sha(self.item.text), self.item.text, vector=(1.0, 0.0, 0.0))
            index.add_batch(generation, (record,))
            entered, resume = threading.Event(), threading.Event()
            class HookedConnection(sqlite3.Connection):
                def execute(inner, sql, parameters=()):
                    result = super().execute(sql, parameters)
                    if sql.startswith("UPDATE retrieval_generations SET status='published'"):
                        entered.set()
                        if not resume.wait(5):
                            raise TimeoutError("Publication test did not resume.")
                    return result
            def connect():
                db = sqlite3.connect(index.path, timeout=5, isolation_level=None, factory=HookedConnection)
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA foreign_keys=ON")
                return db
            index._connect = connect
            errors = []
            def publish():
                try:
                    index.publish(generation, expected_active_generation=None)
                except Exception as exc:
                    errors.append(exc)
            worker = threading.Thread(target=publish, daemon=True)
            worker.start()
            try:
                self.assertTrue(entered.wait(5))
                for i, dependency in enumerate((source, approved, profile_receipt)):
                    with self.assertRaisesRegex(AuthorityError, "held whole-operation lease"):
                        self.provider.revoke_receipt(dependency["receipt_id"], operation_id=f"blocked-{i}")
                self.assertTrue(lease.check(self.request, self.profile))
            finally:
                resume.set()
                worker.join(5)
            self.assertFalse(worker.is_alive())
            self.assertEqual([], errors)
        outcome = self.provider.recover_operation_lease("publish-build")
        self.assertEqual("committed", outcome["status"])
        self.assertEqual("committed", authority.recover(self.request, self.profile)["status"])
        self.provider.revoke_receipt(source["receipt_id"], operation_id="after-publication")
        self.provider.revoke_receipt(profile_receipt["receipt_id"], operation_id="after-profile")
        with self.assertRaises(AuthorityError):
            admission.require_admitted(self.profile, generation)

    def test_index_crash_recovery_requires_released_process_lock(self):
        authority, index, source, _, _ = self._build_fence("crash")
        lease = authority.authorize_index(self.request, self.profile)
        lease.__enter__()
        generation = index.begin_fenced(self.namespace, self.profile.sha256, None,
                           operation_id=lease.operation_binding[0], request_sha256=lease.operation_binding[1])
        index.add_batch(generation, (RetrievalRecordV1(self.namespace, generation, self.profile.sha256,
            self.item.ref, self.item.source_revision, self.item.source_state, self.item.authority,
            self.item.source_anchor, sha(self.item.text), self.item.text, vector=(1.0, 0.0, 0.0)),))
        with self.assertRaisesRegex(AuthorityError, "active or its lock"):
            authority.recover(self.request, self.profile)
        with self.assertRaisesRegex(AuthorityError, "held whole-operation lease"):
            self.provider.revoke_receipt(source["receipt_id"], operation_id="crash-blocked")
        # Simulate process death: the OS closes the lock descriptor, but the host fence stays held.
        lease._release_lock()
        reconcile = index.reconcile_fenced_operation
        def uncertain(*args):
            raise OSError("Index state unavailable.")
        index.reconcile_fenced_operation = uncertain
        with self.assertRaisesRegex(OSError, "unavailable"):
            authority.recover(self.request, self.profile)
        self.assertEqual("held", self.provider.recover_operation_lease("crash-build")["status"])
        index.reconcile_fenced_operation = reconcile
        self.assertEqual({"status": "aborted", "event_sha256": None}, authority.recover(self.request, self.profile))
        with closing(index._connect()) as db:
            for table in ("retrieval_records", "retrieval_exact_terms", "retrieval_fts"):
                self.assertEqual(0, db.execute(f"SELECT COUNT(*) FROM {table} WHERE generation_id=?", (generation,)).fetchone()[0])
            self.assertEqual("aborted", db.execute("SELECT status FROM retrieval_fenced_operations WHERE generation_id=?", (generation,)).fetchone()[0])
        self.provider.revoke_receipt(source["receipt_id"], operation_id="crash-recovered")

    def test_published_crash_recovers_exact_committed_generation(self):
        authority, index, source, _, _ = self._build_fence("published-crash")
        lease = authority.authorize_index(self.request, self.profile)
        lease.__enter__()
        generation = index.begin_fenced(self.namespace, self.profile.sha256, None,
            operation_id=lease.operation_binding[0], request_sha256=lease.operation_binding[1])
        index.add_batch(generation, (RetrievalRecordV1(self.namespace, generation, self.profile.sha256,
            self.item.ref, self.item.source_revision, self.item.source_state, self.item.authority,
            self.item.source_anchor, sha(self.item.text), self.item.text, vector=(1.0, 0.0, 0.0)),))
        index.publish(generation, expected_active_generation=None)
        lease._release_lock()
        recovered = authority.recover(self.request, self.profile)
        self.assertEqual("committed", recovered["status"])
        self.assertEqual(64, len(recovered["event_sha256"]))
        self.assertEqual(recovered, authority.recover(self.request, self.profile))
        self.provider.revoke_receipt(source["receipt_id"], operation_id="published-recovered")

    def test_uncommitted_freeze_receipt_cannot_supply_plan_dependencies(self):
        authority, _, _, approved, _ = self._build_fence("plan-proof")
        policy = authority.source_policy
        frozen = next(item for item in policy.approval_receipts if item["action"] == "planning_freeze")
        evidence = {"receipt_id": frozen["receipt_id"], "idempotency_key": frozen["operation_id"],
                    "operation_intent": {"source_dependencies": [{"receipt_id": approved["receipt_id"]}],
                                         "dependency_set_sha256": "a" * 64}}
        with self.assertRaisesRegex(AuthorityError, "committed freeze lease"):
            policy.require_plan_dependencies(evidence)

    def test_revoked_source_cannot_enter_new_publication_lease(self):
        authority, _, source, _, _ = self._build_fence("revoked")
        self.provider.revoke_receipt(source["receipt_id"], operation_id="before-build")
        with self.assertRaises(AuthorityError):
            with authority.authorize_index(self.request, self.profile):
                self.fail("A revoked source must not enter publication.")
        self.assertEqual("not_admitted", self.provider.recover_operation_lease("revoked-build")["status"])

    def test_exact_host_receipts_enforce_scope_and_current_revocation(self):
        view = self.issue("view", self.view_digest, "view-op")
        source = self.issue("source", self.source_digest, "source-op")
        adapter = LocalSourceReadPolicy(self.provider, {self.view_scope: view, self.source_scope: source})
        self.assertTrue(adapter.require_source_view(self.namespace, self.baseline, "planning:one", "runtime:one"))
        adapter.require_indexable(self.item)
        with self.assertRaises(AuthorityError):
            self.issue("source", "a" * 64, "unapproved-scope")
        from dataclasses import replace
        with self.assertRaises(AuthorityError):
            adapter.require_indexable(replace(self.item, text="changed content"))
        with self.assertRaises(AuthorityError):
            adapter.require_source_view(replace(self.namespace, project_id="other"), self.baseline,
                                        "planning:one", "runtime:one")
        forged = {**source, "target": {**source["target"], "source_scope_sha256": "a" * 64}}
        forged_adapter = LocalSourceReadPolicy(self.provider, {self.source_scope: forged})
        with self.assertRaises(AuthorityError):
            forged_adapter.require_indexable(self.item)
        self.provider.revoke_receipt(source["receipt_id"], operation_id="revoke-source-capability")
        with self.assertRaises(AuthorityError):
            adapter.require_indexable(self.item)
        self.assertTrue(adapter.require_source_view(self.namespace, self.baseline, "planning:one", "runtime:one"))


if __name__ == "__main__":
    unittest.main()
