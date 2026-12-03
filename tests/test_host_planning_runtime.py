"""Tests for host-owned planning runtime admission boundaries."""

import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.authority import AuthorityVerifier
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.host_planning_runtime import (
    HostPlanningRuntimeComposition, _prepare_state_root,
)
from ub_execute.context_bundle.storage import BundleStore
from ub_execute.runtime import Runtime


class _Provider:
    def verify_receipt(self, _receipt):
        raise AuthorityError("No receipt is installed.")

    def admit_current(self, *_args, **_kwargs):
        raise AuthorityError("No current admission is installed.")

    def admit_historical_read(self, *_args, **_kwargs):
        raise AuthorityError("No history admission is installed.")


class HostPlanningRuntimeTests(unittest.TestCase):
    def _composition(self, state):
        acl_patch = patch(
            "ub_execute.context_bundle.host_planning_runtime._require_no_acl",
            return_value=None,
        )
        acl_patch.start()
        self.addCleanup(acl_patch.stop)
        state.mkdir(mode=0o700)
        runtime = Runtime(state, context_authority_provider=_Provider())
        os.chmod(runtime.store.path, 0o600)
        bundle_path = state / "context-bundles.sqlite3"
        store = BundleStore(bundle_path)
        os.chmod(bundle_path, 0o600)
        runtime._context_authority_verifier = AuthorityVerifier(_Provider(), store)
        return HostPlanningRuntimeComposition(
            runtime, SimpleNamespace(admit_run_start=lambda *_args: None),
        )

    def test_host_composition_uses_its_own_real_runtime_and_bundle_store(self):
        with tempfile.TemporaryDirectory(prefix="host-planning-", dir=Path.cwd()) as directory:
            state = Path(directory) / "private-state"
            composition = self._composition(state)
            self.assertEqual(state / "context-bundles.sqlite3", composition.event_store_path)
            self.assertIs(composition.authority, composition.runtime._context_authority_verifier)
            composition._check_state()

    def test_task_lifecycle_admission_stays_closed(self):
        with tempfile.TemporaryDirectory(prefix="host-planning-", dir=Path.cwd()) as directory:
            composition = self._composition(Path(directory) / "private-state")
            with self.assertRaisesRegex(AuthorityError, "does not admit task lifecycle"):
                with composition.admit_event(
                    event_type="context_task_claimed", receipt={}, target={}, payload={},
                    operation_id="task", operation_receipts=(),
                ):
                    self.fail("Task evidence is not configured in this host composition.")

    def test_genesis_needs_authenticated_freeze_and_publication_in_host_store(self):
        with tempfile.TemporaryDirectory(prefix="host-planning-", dir=Path.cwd()) as directory:
            composition = self._composition(Path(directory) / "private-state")
            with self.assertRaisesRegex(AuthorityError, "signed freeze, source, and publication"):
                with composition.admit_event(
                    event_type="runtime_initialized", receipt={}, target={},
                    payload={"run_id": "run-1", "project_id": "project-1"},
                    operation_id="genesis", operation_receipts=(),
                ):
                    self.fail("Caller fields cannot replace host planning evidence.")

    def test_existing_insecure_state_root_is_rejected_without_chmod(self):
        with tempfile.TemporaryDirectory(prefix="host-planning-", dir=Path.cwd()) as directory:
            state = Path(directory) / "existing-state"
            state.mkdir(mode=0o755)
            os.chmod(state, 0o755)
            with self.assertRaises(AuthorityError):
                _prepare_state_root(state)
            self.assertEqual(0o755, state.stat().st_mode & 0o777)

    def test_replaced_state_root_fails_the_pinned_identity_check(self):
        with tempfile.TemporaryDirectory(prefix="host-planning-", dir=Path.cwd()) as directory:
            state = Path(directory) / "private-state"
            composition = self._composition(state)
            moved = Path(directory) / "old-state"
            state.rename(moved)
            state.mkdir(mode=0o700)
            with self.assertRaises(AuthorityError):
                composition._check_state()

    def test_database_with_an_extra_hard_link_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="host-planning-", dir=Path.cwd()) as directory:
            state = Path(directory) / "private-state"
            composition = self._composition(state)
            os.link(state / "context-bundles.sqlite3", Path(directory) / "database-alias")
            with self.assertRaises(AuthorityError):
                composition._check_state()

    def test_journal_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="host-planning-", dir=Path.cwd()) as directory:
            state = Path(directory) / "private-state"
            composition = self._composition(state)
            (state / "context-bundles.sqlite3-journal").symlink_to(state / "state.sqlite3")
            with self.assertRaises(AuthorityError):
                composition._check_state()


if __name__ == "__main__":
    unittest.main()
