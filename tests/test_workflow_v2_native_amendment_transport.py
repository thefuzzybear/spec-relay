"""Check CLI and MCP transport validation for native amendments."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ub_execute.store import WorkflowError
from ub_execute.runtime import Runtime
from ub_execute.tools import _dispatch_call


class NativeAmendmentTransportBoundaryTests(unittest.TestCase):
    def test_mcp_rejects_wrong_top_level_argument_types(self):
        with tempfile.TemporaryDirectory(prefix="relay-amendment-mcp-types-") as temporary:
            runtime = Runtime(temporary)
            cases = {
                "workflow_v2_native_amendment_prepare": {
                    "workflow_input": {}, "repository_root": temporary,
                    "state_path": str(Path(temporary) / "journal.jsonl"), "request": {},
                },
                "workflow_v2_native_amendment_adopt": {
                    "workflow_input": {}, "repository_root": temporary,
                    "state_path": str(Path(temporary) / "journal.jsonl"),
                    "proposal_ref": {"path": ".state/proposal.json", "sha256": "0" * 64},
                    "expected_head": "head", "idempotency_key": "key", "owner_agent_id": "owner",
                },
            }
            for name, valid in cases.items():
                for field in valid:
                    if field == "expected_head":
                        bad_values = (False, 7, [], {})
                    elif isinstance(valid[field], str):
                        bad_values = (None, False, 7, [], {})
                    else:
                        bad_values = (None, False, 7, [], "wrong")
                    for bad in bad_values:
                        arguments = dict(valid)
                        arguments[field] = bad
                        with self.subTest(name=name, field=field, bad_type=type(bad).__name__):
                            with self.assertRaises(WorkflowError):
                                _dispatch_call(runtime, name, arguments, None, None)

    def test_cli_rejects_duplicate_keys_in_new_input_and_request_files(self):
        project = Path(__file__).resolve().parents[1]
        import rfc8785
        rfc_path = Path(rfc8785.__file__).resolve().parent.parent
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        environment["PYTHONPATH"] = os.pathsep.join((str(project / "src"), str(rfc_path)))
        with tempfile.TemporaryDirectory(prefix="relay-amendment-cli-json-") as temporary:
            root = Path(temporary)
            valid_input = root / "input.json"
            valid_input.write_text("{}", encoding="utf-8")
            request = root / "request.json"
            request.write_text('{"reason":"first","reason":"second"}', encoding="utf-8")
            malformed_input = root / "bad-input.json"
            malformed_input.write_text('{"schema":"first","schema":"second"}', encoding="utf-8")
            command = [sys.executable, "-m", "ub_execute.workflow_v2"]
            common = ["--repo-root", temporary, "--state", str(root / "journal.jsonl")]
            for source, request_path in ((malformed_input, request), (valid_input, request)):
                result = subprocess.run(
                    [*command, "native-amendment-prepare", "--input", str(source), *common,
                     "--request", str(request_path)],
                    cwd=project, env=environment, text=True, capture_output=True, timeout=20, check=False,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("duplicate key", result.stderr)
                self.assertNotIn("Traceback", result.stderr)


class NativeAmendmentTransportEndToEndTests(unittest.TestCase):
    def _fixture(self):
        from test_workflow_v2_native_amendments import NativeAmendmentJournalTests
        case = NativeAmendmentJournalTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        return case

    def _environment(self, project):
        import rfc8785
        rfc_path = Path(rfc8785.__file__).resolve().parent.parent
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        environment["PYTHONPATH"] = os.pathsep.join((str(project / "src"), str(project / "tests"), str(rfc_path)))
        return environment

    def _tracked_hashes(self, root):
        import hashlib
        result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"],
                                capture_output=True, check=True)
        hashes = {}
        for raw_path in result.stdout.split(b"\0"):
            if not raw_path:
                continue
            path = raw_path.decode("utf-8")
            target = root / path
            payload = os.readlink(target).encode("utf-8") if target.is_symlink() else target.read_bytes()
            hashes[path] = hashlib.sha256(payload).hexdigest()
        return hashes

    def _assert_journal_preserved(self, case, initial, final):
        initial_lines, final_lines = initial.splitlines(), final.splitlines()
        self.assertEqual(len(final_lines), len(initial_lines) + 1)
        self.assertEqual(final_lines[:len(initial_lines)], initial_lines)
        records = [json.loads(line) for line in final_lines]
        events = [record["event"] for record in records]
        self.assertEqual(sum(event["type"] == "candidate" for event in events), 4)
        self.assertEqual(sum(event["type"] == "repair" for event in events), 4)
        self.assertEqual(events[-1]["type"], "amend_native_contracts")
        self.assertEqual(events[-1]["owner_agent_id"], "owner-original")
        status = __import__("ub_execute.workflow_v2", fromlist=["workflow_status"]).workflow_status(case.base, case.state)
        self.assertEqual(status["owner_agent_id"], "owner-original")
        self.assertEqual(status["recorded_candidate"], "f" * 64)
        self.assertFalse(status["evidence_freshness"]["candidate_current"])
        self.assertEqual(status["evidence_freshness"]["safeguards"]["candidate_cycles"], 4)

    def test_real_cli_prepare_adopt_replay_and_cas(self):
        from ub_execute.workflow_v2.contracts import canonical_bytes
        case = self._fixture()
        project = Path(__file__).resolve().parents[1]
        environment = self._environment(project)
        before = case.state.read_bytes()
        source_before = self._tracked_hashes(case.root)
        input_path = case.root / "raw-input.json"
        request_path = case.root / "request.json"
        proposal_path = case.root / "proposal-ref.json"
        input_path.write_bytes(canonical_bytes(case.value))
        request_path.write_bytes(canonical_bytes(case._request()))
        command = [sys.executable, "-m", "ub_execute.workflow_v2"]
        common = ["--repo-root", str(case.root), "--state", str(case.state)]

        prepared = subprocess.run(
            [*command, "native-amendment-prepare", "--input", str(input_path), *common,
             "--request", str(request_path)], cwd=project, env=environment,
            text=True, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        self.assertEqual(prepared.stderr, "")
        proposal = json.loads(prepared.stdout)
        self.assertEqual(case.state.read_bytes(), before)
        proposal_path.write_bytes(canonical_bytes(proposal["artifact_ref"]))
        adopt_args = ["native-amendment-adopt", "--workflow", str(input_path), *common,
                      "--proposal", str(proposal_path), "--expected-head", proposal["expected_head"],
                      "--idempotency-key", "cli-amendment-key", "--owner-agent-id", "owner-original"]
        adopted = subprocess.run([*command, *adopt_args], cwd=project, env=environment,
                                 text=True, capture_output=True, timeout=30, check=False)
        self.assertEqual(adopted.returncode, 0, adopted.stderr)
        receipt = json.loads(adopted.stdout)
        self.assertEqual(receipt["sequence"], 10)
        self.assertEqual(receipt["effective_compiled_workflow"]["input"]["safeguards_profile"]["proof_contracts"][0]["case_id"],
                         "twice computes the result")
        final = case.state.read_bytes()
        self._assert_journal_preserved(case, before, final)

        replay = subprocess.run([*command, *adopt_args], cwd=project, env=environment,
                                text=True, capture_output=True, timeout=30, check=False)
        self.assertEqual(replay.returncode, 0, replay.stderr)
        replay_receipt = json.loads(replay.stdout)
        self.assertEqual(replay_receipt["head"], receipt["head"])
        self.assertEqual(replay_receipt["effective_compiled_workflow"], receipt["effective_compiled_workflow"])
        for expected_head, key, owner in (("0" * 64, "cli-stale-head", "owner-original"),
                                          (proposal["expected_head"], "cli-amendment-key", "changed-owner")):
            bad = subprocess.run(
                [*command, "native-amendment-adopt", "--input", str(input_path), *common,
                 "--proposal", str(proposal_path), "--expected-head", expected_head,
                 "--idempotency-key", key, "--owner-agent-id", owner],
                cwd=project, env=environment, text=True, capture_output=True, timeout=30, check=False,
            )
            self.assertEqual(bad.returncode, 2, bad.stderr)
            self.assertEqual(bad.stdout, "")
            self.assertNotIn("Traceback", bad.stderr)
            self.assertEqual(case.state.read_bytes(), final)
        self.assertEqual(self._tracked_hashes(case.root), source_before)

    def test_real_mcp_prepare_adopt_replay_and_cas(self):
        case = self._fixture()
        project = Path(__file__).resolve().parents[1]
        environment = self._environment(project)
        before = case.state.read_bytes()
        source_before = self._tracked_hashes(case.root)
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "workflow_v2_native_amendment_prepare", "arguments": {
                    "workflow_input": case.value, "repository_root": str(case.root),
                    "state_path": str(case.state), "request": case._request()}}},
        ]
        process = subprocess.run(
            [sys.executable, "-m", "ub_execute", "--state", str(case.root / ".state/mcp-runtime"), "serve"],
            cwd=project, env=environment,
            input="".join(json.dumps(request) + "\n" for request in requests),
            text=True, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        replies = {item["id"]: item for item in map(json.loads, process.stdout.splitlines())}
        prepared = replies[2]["result"]
        self.assertFalse(prepared["isError"], prepared)
        proposal = prepared["structuredContent"]
        self.assertEqual(case.state.read_bytes(), before)

        calls = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        ]
        adopt_arguments = {"workflow_input": case.value, "repository_root": str(case.root),
                           "state_path": str(case.state), "proposal_ref": proposal["artifact_ref"],
                           "expected_head": proposal["expected_head"], "idempotency_key": "mcp-amendment-key",
                           "owner_agent_id": "owner-original"}
        calls.extend({"jsonrpc": "2.0", "id": index, "method": "tools/call",
                      "params": {"name": "workflow_v2_native_amendment_adopt", "arguments": adopt_arguments}}
                     for index in (2, 3))
        calls.append({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "workflow_v2_native_amendment_adopt", "arguments": {
                **adopt_arguments, "expected_head": "0" * 64, "idempotency_key": "mcp-stale-head"}}})
        process = subprocess.run(
            [sys.executable, "-m", "ub_execute", "--state", str(case.root / ".state/mcp-runtime-2"), "serve"],
            cwd=project, env=environment,
            input="".join(json.dumps(request) + "\n" for request in calls),
            text=True, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        replies = {item["id"]: item for item in map(json.loads, process.stdout.splitlines())}
        first, replay = replies[2]["result"], replies[3]["result"]
        self.assertFalse(first["isError"], first)
        self.assertFalse(replay["isError"], replay)
        self.assertEqual(first["structuredContent"]["head"], replay["structuredContent"]["head"])
        effective = first["structuredContent"]["effective_compiled_workflow"]
        self.assertEqual(effective["input"]["safeguards_profile"]["proof_contracts"][0]["case_id"],
                         "twice computes the result")
        self.assertEqual(replay["structuredContent"]["effective_compiled_workflow"], effective)
        self.assertTrue(replies[4]["result"]["isError"])
        final = case.state.read_bytes()
        self._assert_journal_preserved(case, before, final)
        self.assertEqual(self._tracked_hashes(case.root), source_before)

if __name__ == "__main__":
    unittest.main()
