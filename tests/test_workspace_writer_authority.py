"""Exercise durable workspace writer arbitration with real SQLite transactions."""

from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
from ub_execute.context_bundle.workspace_writer_authority import WorkspaceWriterAuthority


class WorkspaceWriterAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "writers.sqlite3"
        self.static = {"schema": "context-run-workspace-v1", "project_id": "project",
            "repository_root": "/host/workspace", "baseline_sha256": "a" * 64, "host_uid": 1234,
            "approved_volumes": [[1, 2, 3]], "git_executable": "/host/git", "git_sha256": "b" * 64,
            "max_paths": 100, "max_inventory_bytes": 1024}
        self.resource = {"device": 1, "inode": 2, "filesystem_id": [3, 4]}
        self.registration = {"project": {"binding": self.static, "resource": self.resource}}
        self.binding = {**self.static, "run_id": "run", "envelope_sha256": "c" * 64}

    def test_same_resource_is_exclusive_across_authority_instances(self):
        first = WorkspaceWriterAuthority(self.path, self.registration)
        other = WorkspaceWriterAuthority(self.path, self.registration)
        with first.admit_workspace(self.binding) as lease:
            self.assertTrue(lease.current())
            self.assertEqual(sha256_bytes(canonical_json(self.resource)), lease.resource_sha256)
            with self.assertRaisesRegex(AuthorityError, "Another writer"):
                with other.admit_workspace({**self.binding, "run_id": "another"}):
                    self.fail("Concurrent admission must fail")
        self.assertFalse(lease.current())
        with other.admit_workspace(self.binding) as replacement:
            self.assertTrue(replacement.current())

    def test_path_aliases_use_one_resource_identity(self):
        alias = {**self.static, "project_id": "alias", "repository_root": "/alternate/workspace"}
        registration = {**self.registration, "alias": {"binding": alias, "resource": self.resource}}
        authority = WorkspaceWriterAuthority(self.path, registration)
        with authority.admit_workspace(self.binding):
            with self.assertRaisesRegex(AuthorityError, "Another writer"):
                with authority.admit_workspace({**alias, "run_id": "run-2", "envelope_sha256": "d" * 64}):
                    self.fail("Aliases must not admit concurrent writers")

    def test_other_instance_cannot_recover_without_global_supervisor_fence(self):
        first = WorkspaceWriterAuthority(self.path, self.registration)
        second = WorkspaceWriterAuthority(self.path, self.registration)

        class Supervisor:
            @contextmanager
            def admit_writer_recovery(self, lease_id, resource_sha256, binding_sha256):
                yield SimpleNamespace(guarantee="writer_stopped_through_commit", lease_id=lease_id,
                    resource_sha256=resource_sha256, binding_sha256=binding_sha256,
                    proof_sha256="d" * 64, current=lambda: False)

        with first.admit_workspace(self.binding) as live:
            with self.assertRaises(AuthorityError):
                second.recover_abandoned(live._lease_id, Supervisor())
            self.assertTrue(live.current())
            with self.assertRaisesRegex(AuthorityError, "Another writer"):
                with second.admit_workspace(self.binding):
                    self.fail("A live writer must retain the workspace")

    def test_abandoned_record_remains_fenced_after_restart(self):
        WorkspaceWriterAuthority(self.path, self.registration)
        resource = sha256_bytes(canonical_json(self.resource))
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("INSERT INTO workspace_writer_leases VALUES (?,?,?,'held',NULL)", ("f" * 32, resource, "a" * 64))
            db.commit()
        restarted = WorkspaceWriterAuthority(self.path, self.registration)
        self.assertEqual("f" * 32, restarted.held_leases()[0]["lease_id"])
        with self.assertRaisesRegex(AuthorityError, "Another writer"):
            with restarted.admit_workspace(self.binding):
                self.fail("An abandoned lease must remain fenced")

        class Supervisor:
            valid = False

            @contextmanager
            def admit_writer_recovery(inner, lease_id, resource_sha256, binding_sha256):
                yield SimpleNamespace(guarantee="writer_stopped_through_commit", lease_id=lease_id,
                    resource_sha256=resource_sha256, binding_sha256=binding_sha256,
                    proof_sha256="d" * 64, current=lambda: inner.valid)

        supervisor = Supervisor()
        with self.assertRaises(AuthorityError):
            restarted.recover_abandoned("f" * 32, supervisor)

        class LostSupervisor:
            @contextmanager
            def admit_writer_recovery(inner, lease_id, resource_sha256, binding_sha256):
                checks = iter((True, False))
                yield SimpleNamespace(guarantee="writer_stopped_through_commit", lease_id=lease_id,
                    resource_sha256=resource_sha256, binding_sha256=binding_sha256,
                    proof_sha256="d" * 64, current=lambda: next(checks))

        with self.assertRaises(AuthorityError):
            restarted.recover_abandoned("f" * 32, LostSupervisor())
        self.assertEqual("f" * 32, restarted.held_leases()[0]["lease_id"])
        supervisor.valid = True
        restarted.recover_abandoned("f" * 32, supervisor)
        self.assertEqual((), restarted.held_leases())
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(("recovered", "d" * 64), db.execute(
                "SELECT status,recovery_proof_sha256 FROM workspace_writer_leases WHERE lease_id=?",
                ("f" * 32,)).fetchone())
        with restarted.admit_workspace(self.binding) as lease:
            self.assertTrue(lease.current())

    def test_binding_mismatch_does_not_acquire_a_lease(self):
        authority = WorkspaceWriterAuthority(self.path, self.registration)
        with self.assertRaises(AuthorityError):
            with authority.admit_workspace({**self.binding, "git_sha256": "0" * 64}):
                self.fail("Changed host pins must fail")
        with authority.admit_workspace(self.binding) as lease:
            self.assertTrue(lease.current())
            with self.assertRaisesRegex(AuthorityError, "live local writer"):
                authority.recover_abandoned(lease._lease_id, SimpleNamespace(admit_writer_recovery=lambda *args: None))

    def test_explicit_acquisition_stays_held_until_explicit_release(self):
        authority = WorkspaceWriterAuthority(self.path, self.registration)
        lease = authority.acquire_workspace(self.binding)
        self.assertTrue(lease.current())
        other = WorkspaceWriterAuthority(self.path, self.registration)
        with self.assertRaises(AuthorityError):
            other.acquire_workspace(self.binding)
        authority.release_workspace(lease)
        self.assertFalse(lease.current())
        with self.assertRaises(AuthorityError):
            authority.release_workspace(lease)

    def test_request_nonce_replay_is_rejected_after_restart(self):
        authority = WorkspaceWriterAuthority(self.path, self.registration)
        authority.consume_request_nonce("a" * 64, "b" * 32)
        restarted = WorkspaceWriterAuthority(self.path, self.registration)
        with self.assertRaisesRegex(AuthorityError, "already used"):
            restarted.consume_request_nonce("a" * 64, "b" * 32)
        restarted.consume_request_nonce("a" * 64, "c" * 32)

    def test_release_receipt_survives_restart_and_binds_principal(self):
        authority = WorkspaceWriterAuthority(self.path, self.registration)
        lease = authority.acquire_workspace(self.binding)
        authority.release_workspace(lease, principal_sha256="d" * 64)
        restarted = WorkspaceWriterAuthority(self.path, self.registration)
        self.assertTrue(restarted.was_released(lease._lease_id, lease.binding_sha256,
                                              lease.resource_sha256, "d" * 64))
        self.assertFalse(restarted.was_released(lease._lease_id, lease.binding_sha256,
                                               lease.resource_sha256, "e" * 64))


if __name__ == "__main__":
    unittest.main()
