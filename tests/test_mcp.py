import io
import json
import tempfile
import unittest
from unittest.mock import patch

from ub_execute.mcp import _response, serve
from ub_execute.runtime import Runtime
from ub_execute.tools import catalog


class MCPTest(unittest.TestCase):
    def exchange(self, requests):
        with tempfile.TemporaryDirectory() as temporary:
            output = io.StringIO()
            serve(Runtime(temporary), io.StringIO("\n".join(json.dumps(request) for request in requests) + "\n"), output)
            return [json.loads(line) for line in output.getvalue().splitlines()]

    def test_initialize_discover_and_reject_invalid_tool_arguments(self):
        responses = self.exchange([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run_status", "arguments": {"run_id": "missing"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "run_events", "arguments": {"run_id": 5}}},
        ])
        self.assertEqual(len(responses), 4)
        self.assertEqual(responses[0]["result"]["protocolVersion"], "2025-11-25")
        names = {tool["name"] for tool in responses[1]["result"]["tools"]}
        self.assertIn("task_claim", names)
        self.assertIn("check_start", names)
        self.assertTrue(responses[2]["result"]["isError"])
        self.assertTrue(responses[3]["result"]["isError"])

    def test_amendment_tools_append_to_the_frozen_catalog(self):
        from pathlib import Path
        project = Path(__file__).resolve().parents[1]
        legacy = json.loads((project / "tests/fixtures/workflow_v2_legacy_catalog.json").read_text())
        tools = catalog()
        self.assertEqual(tools[:len(legacy)], legacy)
        names = [tool["name"] for tool in tools]
        prepare_index = names.index("workflow_v2_native_amendment_prepare")
        adopt_index = names.index("workflow_v2_native_amendment_adopt")
        self.assertGreaterEqual(prepare_index, len(legacy))
        self.assertEqual(adopt_index, prepare_index + 1)
        prepare, adopt = tools[prepare_index], tools[adopt_index]
        self.assertEqual(set(prepare["inputSchema"]["properties"]),
                         {"workflow_input", "repository_root", "state_path", "request"})
        self.assertEqual(set(adopt["inputSchema"]["properties"]),
                         {"workflow_input", "repository_root", "state_path", "proposal_ref",
                          "expected_head", "idempotency_key", "owner_agent_id"})
        request_schema = prepare["inputSchema"]["properties"]["request"]
        self.assertEqual(set(request_schema["required"]),
                         {"reason", "approval", "amended_profile", "review_ref", "support_inputs", "config_path"})
        self.assertEqual(request_schema["properties"]["support_inputs"]["minItems"], 1)
        self.assertEqual(request_schema["properties"]["support_inputs"]["maxItems"], 128)
        self.assertFalse(prepare["annotations"]["readOnlyHint"])
        self.assertFalse(adopt["annotations"]["readOnlyHint"])
        self.assertFalse(prepare["annotations"]["destructiveHint"])
        self.assertFalse(adopt["annotations"]["destructiveHint"])

    def test_duplicate_keys_are_rejected_only_for_new_amendment_calls(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Runtime(temporary)
            state = {"initialized": True}
            selected = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workflow_v2_native_amendment_prepare","arguments":{"request":{"reason":"first","reason":"second"}}}}'
            with patch("ub_execute.mcp.call") as call:
                response = _response(runtime, selected, state)
                self.assertEqual(response["error"]["code"], -32700)
                self.assertIn("duplicate key", response["error"]["message"])
                call.assert_not_called()

            legacy = '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_status","arguments":{"run_id":"first","run_id":"second"}}}'
            with patch("ub_execute.mcp.call", return_value={"run_id": "second"}) as call:
                response = _response(runtime, legacy, state)
                self.assertEqual(response["result"]["structuredContent"], {"run_id": "second"})
                self.assertEqual(call.call_args.args[2], {"run_id": "second"})

    def test_requires_initialization(self):
        response = self.exchange([{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}])[0]
        self.assertIn("error", response)


if __name__ == "__main__":
    unittest.main()
