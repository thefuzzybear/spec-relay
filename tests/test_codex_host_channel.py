"""Tests for the private Codex channel using a disposable fake server."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.codex_host_channel import CodexHostChannel
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes


class FakeLauncher:
    """Test fixture only. It does not establish process isolation."""

    def launch(self, executable, digest, cwd):
        return subprocess.Popen([str(executable)], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, close_fds=True, bufsize=0)

    def close(self, process):
        process.stdin.close()
        process.stdout.close()
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=3)


class CodexHostChannelTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.log = self.root / "input.json"

    def server(self, *, reject=False):
        script = self.root / ("reject-server" if reject else "fake-server")
        code = '''#!/usr/bin/python3
import json,sys
for line in sys.stdin:
    value=json.loads(line)
    method=value.get("method")
    if method == "initialized":
        continue
    request_id=value["id"]
    if method == "initialize":
        assert value["params"]["capabilities"] == {"experimentalApi": True, "requestAttestation": False}
        result={}
    elif method == "thread/start":
        assert value["params"]["sandbox"] == "read-only"
        assert value["params"]["approvalPolicy"] == "on-request"
        assert value["params"]["ephemeral"] is True
        result={"thread":{"id":"thread-test"}}
    elif method == "thread/inject_items":
        with open(LOG_PATH,"w",encoding="utf-8") as output:
            json.dump(value["params"],output)
        if REJECT:
            print(json.dumps({"id":request_id,"error":{"code":-1}}),flush=True)
            continue
        result={}
    else:
        raise RuntimeError(method)
    print(json.dumps({"method":"fixture/notice","params":{}}),flush=True)
    print(json.dumps({"id":request_id,"result":result}),flush=True)
'''.replace("LOG_PATH", repr(str(self.log))).replace("REJECT", repr(reject))
        script.write_text(code, encoding="utf-8")
        os.chmod(script, 0o700)
        return script, hashlib.sha256(script.read_bytes()).hexdigest()

    def test_inserts_exact_page_without_starting_a_turn(self):
        executable, digest = self.server()
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        self.assertEqual("thread-test", channel.start())
        page = {"text": "x" * 120000}
        identity = {"page_sha256": sha256_bytes(canonical_json(page)), "task_id": "task-1"}
        observation = channel.inject_context(identity, page)
        received = json.loads(self.log.read_text())
        self.assertEqual("thread-test", received["threadId"])
        self.assertEqual(1, len(received["items"]))
        item = received["items"][0]
        self.assertEqual({"schema": "spec-relay-injected-page-v1", "identity": identity, "content": page},
                         json.loads(item["content"][0]["text"]))
        self.assertEqual(sha256_bytes(canonical_json(item)), observation.item_sha256)
        self.assertEqual(identity["page_sha256"], observation.payload_sha256)
        with self.assertRaises(AuthorityError):
            channel.inject_context({**identity, "page_sha256": "0" * 64}, page)

    def test_rejected_insertion_cannot_produce_an_observation(self):
        executable, digest = self.server(reject=True)
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        channel.start()
        page = {"text": "context"}
        with self.assertRaises(AuthorityError):
            channel.inject_context({"page_sha256": sha256_bytes(canonical_json(page))}, page)
        with self.assertRaises(AuthorityError):
            channel.inject_context({"page_sha256": sha256_bytes(canonical_json(page))}, page)

    def test_changed_executable_is_rejected_before_launch(self):
        executable, digest = self.server()
        executable.write_text("changed", encoding="utf-8")
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        with self.assertRaises(AuthorityError):
            channel.start()

    def test_no_launcher_cannot_start_a_process(self):
        executable, digest = self.server()
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model")
        with self.assertRaises(AuthorityError):
            channel.start()

    def test_close_discards_buffered_events_before_restart(self):
        executable, digest = self.server()
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        channel.start()
        channel._buffer.extend(b'{"method":"stale"}\n')
        channel.close()
        self.assertEqual("thread-test", channel.start())


if __name__ == "__main__":
    unittest.main()
