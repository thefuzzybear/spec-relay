import io
import json
import tempfile
import unittest
from pathlib import Path

import test_bundle_core as _context_test_bootstrap  # noqa: F401

from ub_execute.cli import main
from ub_execute.mcp import serve
from ub_execute.runtime import Runtime
from ub_execute.store import WorkflowError
from ub_execute.tools import catalog


ROOT = Path(__file__).parent


class PublicContextBundleTest(unittest.TestCase):
    def test_legacy_catalog_definitions_are_pinned_and_extensions_are_additive(self):
        expected = json.loads((ROOT / "fixtures/context_bundle/legacy_tool_catalog_v060.json").read_text())
        actual = catalog()
        self.assertEqual(actual[:50], expected)
        self.assertEqual([item["name"] for item in actual[50:53]], [
            "run_walkthrough_start", "run_walkthrough_record", "run_walkthrough_finish",
        ])
        self.assertEqual([item["name"] for item in actual[53:]], [
            "context_bundle_capabilities", "context_bundle_validate",
            "context_planning_state", "context_retrieve",
        ])

    def test_capabilities_fail_closed_for_unavailable_backends(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = Runtime(temporary).context_bundle_capabilities()
        self.assertEqual(result["runtime"]["retrieval"], "unavailable_no_admitted_service_adapter")
        self.assertEqual(result["runtime"]["semantic_retrieval"], "adapter_gated_no_admitted_mlx_backend")
        self.assertEqual(result["runtime"]["host_authority"], "unavailable")
        self.assertEqual(result["runtime"]["walkthrough_evidence"], "unavailable_no_host_evidence_verifier")
        self.assertEqual(result["release_qualification"], "not_claimed")

    def test_draft_validation_reports_findings_without_certifying_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = Runtime(temporary).context_bundle_validate({"records": [{
                "id": "SRC-1", "kind": "source", "revision": 1,
                "authority": {"decision_status": "approved"},
            }]})
        self.assertFalse(result["valid"])
        self.assertFalse(result["freeze_ready"])
        self.assertFalse(result["authority_resolved"])
        self.assertEqual(result["unresolved_authority"], ["SRC-1"])
        self.assertIn("source_authority_unverified", [item["code"] for item in result["findings"]])

    def test_planning_state_uses_durable_store_and_requires_host_provider(self):
        class HostProvider:
            def verify_receipt(self, receipt):
                raise AssertionError("An empty state read must not request a write receipt.")

            def admit_current(self, *args, **kwargs):
                raise AssertionError("An empty state read must not request a write admission.")

            def admit_historical_read(self, *args, **kwargs):
                raise AssertionError("An empty state read has no historical artifacts.")

        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(WorkflowError, "injected host authority provider"):
                Runtime(temporary).context_planning_state("workflow:example")
            state = Runtime(temporary, context_authority_provider=HostProvider()).context_planning_state(
                "workflow:example",
            )
            self.assertEqual(state["event_revision"], 0)
            self.assertIsNone(state["planning_revision"])
            self.assertFalse(state["frozen"])
            self.assertTrue((Path(temporary) / "context-bundles.sqlite3").is_file())

    def test_retrieval_interface_fails_closed_without_injected_service(self):
        from hashlib import sha256
        with tempfile.TemporaryDirectory() as temporary:
            result = Runtime(temporary).context_retrieve({
                "namespace": {"project_id": "p", "bundle_id": "b", "run_id": "r",
                              "baseline_sha256": sha256(b"base").hexdigest(), "overlay_sha256": None},
                "generation_id": "g1", "query": "find contract", "query_kind": "document",
            })
        self.assertEqual(result["semantic_state"], "unavailable")
        self.assertEqual(result["hits"], [])
        self.assertIn("No admitted knowledge service", result["reason"])

    def test_mcp_and_cli_expose_the_additive_status_tool(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "context_bundle_capabilities", "arguments": {}}},
        ]
        with tempfile.TemporaryDirectory() as temporary:
            output = io.StringIO()
            serve(Runtime(temporary), io.StringIO("\n".join(map(json.dumps, requests)) + "\n"), output)
        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(responses[1]["result"]["tools"][-4]["name"], "context_bundle_capabilities")
        self.assertEqual(responses[2]["result"]["structuredContent"]["runtime"]["semantic_retrieval"],
                         "adapter_gated_no_admitted_mlx_backend")

        stdout = io.StringIO()
        from contextlib import redirect_stdout
        from unittest.mock import patch
        with patch("sys.argv", ["ub-execute", "tools"]), redirect_stdout(stdout):
            main()
        self.assertEqual(json.loads(stdout.getvalue())["tools"][-4]["name"], "context_bundle_capabilities")

        stdout = io.StringIO()
        args = json.dumps({"bundle": {"records": [{
            "id": "SRC-CLI", "kind": "source", "revision": 1,
        }]}})
        with tempfile.TemporaryDirectory() as temporary, patch(
                "sys.argv", ["ub-execute", "--state", temporary, "call", "context_bundle_validate", "--args", args]), \
                redirect_stdout(stdout):
            main()
        cli_result = json.loads(stdout.getvalue())
        self.assertFalse(cli_result["authority_resolved"])
        self.assertFalse(cli_result["freeze_ready"])


if __name__ == "__main__":
    unittest.main()
