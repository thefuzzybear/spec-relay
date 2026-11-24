"""Disposable signed-host tests for exact retrieval source capabilities."""

import hashlib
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
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import RecordRef
from ub_execute.context_bundle.local_authority import (DelegationPolicyV1, OpenSSLEd25519Key,
    UnixAuthorityService, UnixSocketPlanningFreezeProvider)
from ub_execute.context_bundle.local_retrieval_authority import (LocalSourceReadPolicy, capability_scope,
    index_source_digest, source_view_digest, index_build_digest, index_dependency_digest,
    LocalIndexBuildAuthority, LocalProfileAdmission)
from ub_execute.context_bundle.local_engine_authority import EngineLaunchSpec, verify_engine_launch
from ub_execute.context_bundle.retrieval import (IndexBuildRequestV1, IndexInputV1, RetrievalNamespaceV1,
    RetrievalProfileV1, RetrievalRecordV1, SQLiteRetrievalIndex)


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
        self.namespace = RetrievalNamespaceV1("project", "bundle", "run", sha("baseline"), sha("history"))
        self.baseline = RecordRef("baseline", 1, "repository_baseline", 1, self.namespace.baseline_sha256)
        ref = RecordRef("source", 1, "source", 1, sha("record"))
        self.item = IndexInputV1(self.namespace, ref, "rev-1", "accepted", "frozen_plan", "record:1", "approved text")
        self.view_digest = source_view_digest(self.namespace, self.baseline, "planning:one", "runtime:one")
        self.source_digest = index_source_digest(self.item)
        self.view_scope = capability_scope("view", self.view_digest)
        self.source_scope = capability_scope("source", self.source_digest)
        self.profile = RetrievalProfileV1("test", "model", sha("weights"), sha("tokenizer"), sha("inference"),
            "l2_unit_v1", 3, "doc: ", "code: ", "query: ", sha("chunking"))
        self.request = IndexBuildRequestV1(self.namespace, (ref,))
        self.index_digest = index_build_digest(self.request, self.profile)
        self.index_scope = "retrieval:index:" + self.index_digest
        self.engine_spec = EngineLaunchSpec("/fixture/rapid-mlx", sha("cli"), 4096,
            "/fixture/runtime.lock", sha("runtime"), 4096, "/fixture/model", "/fixture/scratch",
            "/fixture/policy.sb", sha("policy"), 4096, 4096, 4096, sha("report"),
            (subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], text=True).strip()
             if sys.platform == "darwin" else "fixture-build"), "arm64", 12345, 2, 1000, 5000, 2000, 1)
        self.engine_scope = "retrieval:engine:" + self.engine_spec.sha256
        self.qualification_scope = "retrieval:qualification:" + self.engine_spec.sha256
        self.policy = DelegationPolicyV1.approved(principal_uid=os.geteuid(), issuer="test-host",
            delegation_id="test-delegation", delegation_version=1,
            allowed_actions=("authority_receipt_revoke", "retrieval_source_read", "retrieval_index_build",
                             "planning_freeze", "source_approval", "retrieval_profile_admission",
                             "retrieval_engine_launch", "retrieval_engine_qualification"),
            allowed_scopes=("authority:revoke", "planning:freeze", "source:approve", self.index_scope,
                            "retrieval:profile:" + self.profile.sha256, self.engine_scope,
                            self.qualification_scope, self.view_scope, self.source_scope),
            expires_at=time.time() + 3600, bootstrap_signer=bootstrap)
        self.service = UnixAuthorityService(root / "host.sock", root / "host.sqlite", signer=host,
            bootstrap_verifier=bootstrap, bootstrap_policy=self.policy).start()
        self.addCleanup(self.service.close)
        self.provider = UnixSocketPlanningFreezeProvider(root / "host.sock", host)

    def issue(self, kind, digest, operation):
        scope = capability_scope(kind, digest)
        target = {"action": "retrieval_source_read", "workflow_stream": "host:retrieval-source",
            "policy_sha256": self.policy.policy_sha256, "scope": [scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "source_scope_sha256": digest, "source_scope_kind": kind}
        return self.provider.issue_authority_receipt(target, operation_id=operation, operation_sha256=sha(operation))

    def _build_fence(self, label):
        view = self.issue("view", self.view_digest, label + "-view")
        source = self.issue("source", self.source_digest, label + "-source")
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
        source_policy = LocalSourceReadPolicy(self.provider, {self.view_scope: view, self.source_scope: source},
                                             approval_receipts=(frozen, approved, profile_receipt))
        deps = source_policy.dependency_receipts()
        target = {"action": "retrieval_index_build", "workflow_stream": "host:index",
            "policy_sha256": self.policy.policy_sha256, "scope": [self.index_scope],
            "expected_parent_revision": 0, "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version,
            "index_request_sha256": self.index_digest, "dependency_receipts_sha256": index_dependency_digest(deps)}
        receipt = self.provider.issue_authority_receipt(target, operation_id=label + "-build", operation_sha256=sha(label))
        index = SQLiteRetrievalIndex(Path(self.temp.name) / (label + "-index.sqlite"))
        locks = Path(self.temp.name) / (label + "-locks")
        locks.mkdir(mode=0o700)
        return LocalIndexBuildAuthority(self.provider, index, source_policy, receipt, locks), index, source, approved, profile_receipt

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
        with index._connect() as db:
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
