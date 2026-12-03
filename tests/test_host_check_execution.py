"""Tests for frozen check command configuration and resolution."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.contracts import CheckCatalog, CheckDefinition
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.identity import context_identity_sha256
from ub_execute.context_bundle.check_execution import FrozenCheckExecutionResolver
from ub_execute.context_bundle.host_planning_runtime import HostPlanningRuntimeComposition
from ub_execute.context_bundle.storage import BundleStore
from ub_execute.context_bundle.authority import AuthorityVerifier
from ub_execute.runtime import Runtime


def _config(executable="/usr/bin/env", digest=None):
    if digest is None:
        digest = hashlib.sha256(Path(executable).read_bytes()).hexdigest()
    return {
        "schema": "context-check-execution-v1", "executable": executable,
        "executable_sha256": digest, "argv": ["--version"],
        "working_directory": ".", "environment": {"LANG": "C", "PGHOST": "127.0.0.1"},
        "timeout_seconds": 30,
        "isolation_policy": {
            "schema": "context-check-isolation-v1", "profile": "darwin_seatbelt_v1",
            "network": {"mode": "allowlist", "endpoints": ["tcp://127.0.0.1:5432"]},
            "candidate_access": "read_only", "scratch_access": "private",
            "credential_access": "deny", "child_processes": "contained",
        },
    }


class FrozenCheckExecutionTests(unittest.TestCase):
    def test_absent_execution_config_preserves_legacy_definition_digest(self):
        definition = CheckDefinition.create(
            id="CHECK-1", revision=1, check_type="unit", owner="TASK-1",
            requirement_ids=("REQ-1",), criterion_ids=("AC-1",), profile="context_acceptance_v1",
            applicability={"platform": True},
        )
        expected = context_identity_sha256("check_definition", {
            "identity_version": "check-definition-v3", "id": "CHECK-1", "revision": 1,
            "check_type": "unit", "owner": "TASK-1", "requirement_ids": ("REQ-1",),
            "criterion_ids": ("AC-1",), "profile": "context_acceptance_v1",
            "applicability": {"platform": True},
        })
        self.assertEqual(expected, definition.content_sha256)

    def test_execution_configuration_changes_definition_and_catalog_identity(self):
        base = dict(id="CHECK-1", revision=1, check_type="unit", owner="TASK-1",
                    requirement_ids=("REQ-1",), criterion_ids=("AC-1",),
                    profile="context_acceptance_v1", applicability={"platform": True})
        without = CheckDefinition.create(**base)
        with_execution = CheckDefinition.create(**base, execution_config=_config())
        self.assertNotEqual(without.content_sha256, with_execution.content_sha256)
        self.assertNotEqual(CheckCatalog((without,)).content_sha256,
                            CheckCatalog((with_execution,)).content_sha256)
        self.assertEqual("allowlist", with_execution.execution_config["isolation_policy"]["network"]["mode"])

    def test_empty_argv_and_candidate_root_working_directory_are_valid(self):
        values = _config()
        values["argv"] = []
        definition = CheckDefinition.create(
            id="CHECK-1", revision=1, check_type="unit", owner="TASK-1",
            requirement_ids=(), criterion_ids=("AC-1",), profile="context_acceptance_v1",
            applicability={}, execution_config=values,
        )
        self.assertEqual((), definition.execution_config["argv"])
        self.assertEqual(".", definition.execution_config["working_directory"])

    def test_docker_v2_pins_image_and_in_image_executable(self):
        values = {
            "schema": "context-check-execution-v2",
            "runtime": {
                "kind": "docker",
                "image_ref": "semgrep/semgrep@sha256:" + "a" * 64,
                "image_digest": "a" * 64,
                "executable": "/usr/local/bin/semgrep",
                "executable_sha256": "b" * 64,
            },
            "argv": ["--version"], "working_directory": ".", "environment": {"LANG": "C"},
            "timeout_seconds": 30,
            "isolation_policy": {
                "schema": "context-check-isolation-v1", "profile": "docker_container_v1",
                "network": {"mode": "none", "endpoints": []},
                "candidate_access": "read_only", "scratch_access": "private",
                "credential_access": "deny", "child_processes": "contained",
            },
        }
        definition = CheckDefinition.create(
            id="CHECK-DOCKER", revision=1, check_type="unit", owner="TASK-1",
            requirement_ids=(), criterion_ids=("AC-1",), profile="context_acceptance_v1",
            applicability={}, execution_config=values,
        )
        self.assertEqual("context-check-execution-v2", definition.execution_config["schema"])
        self.assertEqual(values["runtime"], dict(definition.execution_config["runtime"]))

    def test_docker_v2_rejects_image_tag_without_matching_digest(self):
        values = {
            "schema": "context-check-execution-v2",
            "runtime": {"kind": "docker", "image_ref": "semgrep/semgrep:latest",
                         "image_digest": "a" * 64, "executable": "/bin/sh",
                         "executable_sha256": "b" * 64},
            "argv": [], "working_directory": ".", "environment": {}, "timeout_seconds": 10,
            "isolation_policy": {
                "schema": "context-check-isolation-v1", "profile": "docker_container_v1",
                "network": {"mode": "none", "endpoints": []},
                "candidate_access": "read_only", "scratch_access": "private",
                "credential_access": "deny", "child_processes": "contained",
            },
        }
        with self.assertRaises(ValidationError):
            CheckDefinition.create(
                id="CHECK-DOCKER", revision=1, check_type="unit", owner="TASK-1",
                requirement_ids=(), criterion_ids=("AC-1",), profile="context_acceptance_v1",
                applicability={}, execution_config=values,
            )

    def test_configuration_rejects_secret_environment_and_malformed_endpoints(self):
        for key in ("PGPASSWORD", "DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "PYTHONPATH",
                    "BASH_ENV", "NODE_OPTIONS", "HOME"):
            values = _config()
            values["environment"][key] = "untrusted"
            with self.subTest(key=key), self.assertRaises(ValidationError):
                CheckDefinition.create(
                    id="CHECK-1", revision=1, check_type="unit", owner="TASK-1",
                    requirement_ids=(), criterion_ids=("AC-1",), profile="context_acceptance_v1",
                    applicability={}, execution_config=values,
                )
        values = _config()
        values["isolation_policy"]["network"]["endpoints"] = [["not", "hashable"]]
        with self.assertRaises(ValidationError):
            CheckDefinition.create(
                id="CHECK-1", revision=1, check_type="unit", owner="TASK-1",
                requirement_ids=(), criterion_ids=("AC-1",), profile="context_acceptance_v1",
                applicability={}, execution_config=values,
            )

    def test_resolver_reads_frozen_definition_and_rechecks_executable_pin(self):
        if os.uname().sysname != "Darwin":
            self.skipTest("Executable ACL verification requires macOS.")
        provider = SimpleNamespace(
            verify_receipt=lambda _receipt: None,
            admit_current=lambda *_args, **_kwargs: None,
            admit_historical_read=lambda *_args, **_kwargs: None,
        )
        with tempfile.TemporaryDirectory(prefix="check-plan-") as directory:
            state = Path(directory) / "private-state"
            state.mkdir(mode=0o700)
            runtime = Runtime(state, context_authority_provider=provider)
            os.chmod(runtime.store.path, 0o600)
            bundle_path = state / "context-bundles.sqlite3"
            store = BundleStore(bundle_path)
            os.chmod(bundle_path, 0o600)
            runtime._context_authority_verifier = AuthorityVerifier(provider, store)
            host = HostPlanningRuntimeComposition(
                runtime, SimpleNamespace(admit_run_start=lambda *_args: None),
            )
            definition = CheckDefinition.create(
                id="CHECK-1", revision=1, check_type="unit", owner="TASK-1",
                requirement_ids=("REQ-1",), criterion_ids=("AC-1",),
                profile="context_acceptance_v1", applicability={}, execution_config=_config(),
            )
            catalog = CheckCatalog((definition,))
            snapshot = SimpleNamespace(
                review_content_sha256="a" * 64,
                foundation=SimpleNamespace(check_catalog_sha256=catalog.content_sha256),
                records=(SimpleNamespace(id="TASK-1", kind="task", body={"checks": ("CHECK-1",)}),),
            )
            state_values = iter(
                [{"stream": "plan-1", "frozen": True, "review_content_sha256": "a" * 64,
                  "event_head_sha256": "b" * 64},
                 {"stream": "plan-1", "frozen": True, "review_content_sha256": "a" * 64,
                  "event_head_sha256": "b" * 64},
                 {"stream": "plan-1", "frozen": True, "review_content_sha256": "a" * 64,
                  "event_head_sha256": "b" * 64},
                 {"stream": "plan-1", "frozen": True, "review_content_sha256": "a" * 64,
                  "event_head_sha256": "c" * 64}]
            )
            runtime._context_planning_state = lambda _stream: next(state_values)
            runtime._context_planning_snapshot = lambda _stream: snapshot
            runtime._context_planning_inputs = lambda: {"check_catalog": catalog}
            resolved = FrozenCheckExecutionResolver(host).resolve("plan-1", "TASK-1", "CHECK-1")
            self.assertEqual(definition.content_sha256, resolved.check_sha256)
            self.assertEqual(hashlib.sha256(Path("/usr/bin/env").read_bytes()).hexdigest(),
                             resolved.executable_identity["sha256"])
            self.assertIn("validate_or_replace_path_before_execution", resolved.runner_requirements)

            with self.assertRaisesRegex(AuthorityError, "changed during resolution"):
                FrozenCheckExecutionResolver(host).resolve("plan-1", "TASK-1", "CHECK-1")

    def test_resolver_rejects_a_frozen_check_without_execution_config(self):
        definition = CheckDefinition.create(
            id="CHECK-1", revision=1, check_type="unit", owner="TASK-1",
            requirement_ids=(), criterion_ids=("AC-1",), profile="context_acceptance_v1",
            applicability={},
        )
        catalog = CheckCatalog((definition,))
        runtime = SimpleNamespace(
            _context_planning_state=lambda _stream: {
                "stream": "plan-1", "frozen": True,
                "review_content_sha256": "a" * 64, "event_head_sha256": "b" * 64,
            },
            _context_planning_snapshot=lambda _stream: SimpleNamespace(
                review_content_sha256="a" * 64,
                foundation=SimpleNamespace(check_catalog_sha256=catalog.content_sha256),
                records=(SimpleNamespace(id="TASK-1", kind="task", body={"checks": ["CHECK-1"]}),),
            ),
            _context_planning_inputs=lambda: {"check_catalog": catalog},
        )
        host = object.__new__(HostPlanningRuntimeComposition)
        host.runtime = runtime
        host._check_state = lambda: None
        resolver = object.__new__(FrozenCheckExecutionResolver)
        resolver.planning_host = host
        with self.assertRaisesRegex(AuthorityError, "no approved execution configuration"):
            resolver.resolve("plan-1", "TASK-1", "CHECK-1")


if __name__ == "__main__":
    unittest.main()
