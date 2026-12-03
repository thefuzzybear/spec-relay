"""Tests for the private Codex channel using a disposable fake server."""

import hashlib
import hmac
import base64
import json
import os
import select
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from contextlib import contextmanager
from types import SimpleNamespace

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.codex_host_channel import CodexHostChannel
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
from ub_execute.context_bundle.codex_delivery_observer import CodexDeliveryObserver
from ub_execute.context_bundle.delivery_witness import HostBoundDeliveryWitnessVerifier, SignedHostDeliveryWitnessVerifier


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

    def server(self, *, reject=False, close_during_insertion=False, close_after_insertion=False):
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
        if CLOSE_DURING_INSERTION:
            print(json.dumps({"method":"thread/closed","params":{"threadId":"thread-test"}}),flush=True)
        if REJECT:
            print(json.dumps({"id":request_id,"error":{"code":-1}}),flush=True)
            continue
        result={}
    else:
        raise RuntimeError(method)
    print(json.dumps({"method":"fixture/notice","params":{}}),flush=True)
    print(json.dumps({"id":request_id,"result":result}),flush=True)
    if method == "thread/inject_items" and CLOSE_AFTER_INSERTION:
        print(json.dumps({"method":"thread/closed","params":{"threadId":"thread-test"}}),flush=True)
'''.replace("LOG_PATH", repr(str(self.log))).replace("REJECT", repr(reject)).replace(
            "CLOSE_DURING_INSERTION", repr(close_during_insertion)).replace(
            "CLOSE_AFTER_INSERTION", repr(close_after_insertion))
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

    def test_thread_closed_before_insertion_response_invalidates_observation(self):
        executable, digest = self.server(close_during_insertion=True)
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        thread = channel.start()
        page = {"text": "context"}
        with self.assertRaisesRegex(AuthorityError, "recipient thread"):
            channel.inject_context_for_thread(thread, {"page_sha256": sha256_bytes(canonical_json(page))}, page)
        self.assertFalse(channel.thread_is_current(thread))
        with self.assertRaises(AuthorityError):
            channel.inject_context({"page_sha256": sha256_bytes(canonical_json(page))}, page)

    def test_queued_thread_close_invalidates_liveness_after_insertion(self):
        executable, digest = self.server(close_after_insertion=True)
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        thread = channel.start()
        page = {"text": "context"}
        channel.inject_context_for_thread(thread, {"page_sha256": sha256_bytes(canonical_json(page))}, page)
        if b"\n" not in channel._buffer:
            self.assertTrue(select.select([channel._process.stdout], [], [], 3)[0])
        self.assertFalse(channel.thread_is_current(thread))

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

    def test_observer_signs_only_the_page_inserted_for_the_admitted_recipient(self):
        executable, digest = self.server()
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        channel.start()
        page = {"text": "required context"}
        identity = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                    "packet_sha256": "b" * 64, "page_bytes": 1024, "principal_id": "agent",
                    "issuer": "host", "page_index": 0, "page_sha256": sha256_bytes(canonical_json(page))}
        lease = SimpleNamespace(guarantee="through_signature", identity_sha256=sha256_bytes(canonical_json(identity)),
                                thread_id="thread-test", current=lambda: True, record_witness=lambda witness: None,
                                discard_witness=lambda witness: None)

        @contextmanager
        def admit(identity_sha):
            self.assertEqual(lease.identity_sha256, identity_sha)
            yield lease

        class Signer:
            calls = 0
            def sign(self, message):
                self.calls += 1
                return hmac.digest(b"test-only-key", message, "sha512")
            def verify(self, message, signature):
                return hmac.compare_digest(signature, hmac.digest(b"test-only-key", message, "sha512"))

        signer = Signer()
        observer = CodexDeliveryObserver(channel, SimpleNamespace(admit_delivery=admit), signer, clock=lambda: 1000)
        witness = observer.deliver(identity, page)
        recipient = SimpleNamespace(thread="thread-test")
        recipient.verify_delivery_recipient = lambda received, thread, historical: thread == recipient.thread
        recipient.verify_delivery_witness = lambda received, thread, witness, historical: thread == recipient.thread
        @contextmanager
        def admit_verification(identity_sha, thread):
            yield SimpleNamespace(guarantee="through_commit", identity_sha256=identity_sha,
                                  thread_id=thread, current=lambda: recipient.thread == thread)
        recipient.admit_delivery_verification = admit_verification
        verifier = HostBoundDeliveryWitnessVerifier(signer, recipient, max_age_seconds=300, clock=lambda: 1001)
        self.assertEqual("agent", verifier.verify_delivery(witness, identity).principal_id)
        self.assertEqual(1, signer.calls)
        self.assertEqual("thread-test", json.loads(self.log.read_text())["threadId"])
        with self.assertRaises(AuthorityError):
            verifier.verify_delivery(witness, {**identity, "principal_id": "other"})
        with self.assertRaises(AuthorityError):
            verifier.verify_delivery({**witness, "thread_id": "other"}, identity)
        with self.assertRaises(AuthorityError):
            SignedHostDeliveryWitnessVerifier(signer, max_age_seconds=300, clock=lambda: 1001).verify_delivery(witness, identity)
        recipient.thread = "replacement-thread"
        with self.assertRaises(AuthorityError):
            verifier.verify_historical_delivery(witness, identity)
        with self.assertRaises(AuthorityError):
            observer.deliver(identity, {"text": "changed"})
        self.assertEqual(1, signer.calls)
        lease.thread_id = "another-thread"
        self.log.write_text("no delivery")
        with self.assertRaises(AuthorityError):
            observer.deliver(identity, page)
        self.assertEqual("no delivery", self.log.read_text())
        self.assertEqual(1, signer.calls)
        lease.thread_id = "thread-test"

        class LeaseLosingChannel:
            def inject_context_for_thread(inner_self, thread, delivered_identity, content):
                observation = channel.inject_context_for_thread(thread, delivered_identity, content)
                lease.current = lambda: False
                return observation

        lost = CodexDeliveryObserver(LeaseLosingChannel(), SimpleNamespace(admit_delivery=admit), signer,
                                     clock=lambda: 1000)
        with self.assertRaises(AuthorityError):
            lost.deliver(identity, page)
        self.assertEqual(1, signer.calls)
        retained = set()
        lease.current = lambda: True
        lease.record_witness = retained.add
        lease.discard_witness = retained.discard
        times = iter((1000, 1001, 1301))
        expired = CodexDeliveryObserver(channel, SimpleNamespace(admit_delivery=admit), signer,
                                        clock=lambda: next(times))
        with self.assertRaisesRegex(AuthorityError, "expired"):
            expired.deliver(identity, page)
        self.assertEqual(set(), retained)

    def test_observer_does_not_sign_after_lease_loss_or_rejected_insertion(self):
        executable, digest = self.server(reject=True)
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        channel.start()
        page = {"text": "context"}
        identity = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                    "packet_sha256": "b" * 64, "page_bytes": 1024, "principal_id": "agent",
                    "issuer": "host", "page_index": 0, "page_sha256": sha256_bytes(canonical_json(page))}
        lease = SimpleNamespace(guarantee="through_signature", identity_sha256=sha256_bytes(canonical_json(identity)),
                                thread_id="thread-test", current=lambda: False, record_witness=lambda witness: None,
                                discard_witness=lambda witness: None)

        @contextmanager
        def admit(_):
            yield lease

        class Signer:
            def sign(self, message):
                raise AssertionError("Rejected delivery must not be signed")
            def verify(self, message, signature):
                return False

        observer = CodexDeliveryObserver(channel, SimpleNamespace(admit_delivery=admit), Signer(), clock=lambda: 1000)
        with self.assertRaises(AuthorityError):
            observer.deliver(identity, page)
        self.assertFalse(self.log.exists())
        lease.current = lambda: True
        with self.assertRaises(AuthorityError):
            observer.deliver(identity, page)

    def test_observer_witness_verifies_with_ed25519(self):
        from ub_execute.context_bundle.local_authority import OpenSSLEd25519Key
        from ub_execute.context_bundle.host_config import _compose_delivery_witness
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("OpenSSL is required for the Ed25519 fixture.")
        private, public = self.root / "private.pem", self.root / "public.pem"
        subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(private, 0o600)
        subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        signer = OpenSSLEd25519Key(public_key_path=public, private_key_path=private, openssl=openssl)
        executable, digest = self.server()
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        channel.start()
        page = {"text": "required context"}
        identity = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                    "packet_sha256": "b" * 64, "page_bytes": 1024, "principal_id": "agent",
                    "issuer": "host", "page_index": 0, "page_sha256": sha256_bytes(canonical_json(page))}

        @contextmanager
        def admit(digest):
            yield SimpleNamespace(guarantee="through_signature", identity_sha256=digest,
                                  thread_id="thread-test", current=lambda: True, record_witness=lambda witness: None,
                                  discard_witness=lambda witness: None)

        witness = CodexDeliveryObserver(channel, SimpleNamespace(admit_delivery=admit), signer,
                                        clock=lambda: 1000).deliver(identity, page)
        recipients = SimpleNamespace(verify_delivery_recipient=lambda received, thread, historical:
                                     received == identity and thread == "thread-test",
                                     verify_delivery_witness=lambda received, thread, witness, historical:
                                     received == identity and thread == "thread-test")
        @contextmanager
        def admit_verification(identity_sha, thread):
            yield SimpleNamespace(guarantee="through_commit", identity_sha256=identity_sha,
                                  thread_id=thread, current=lambda: True)
        recipients.admit_delivery_verification = admit_verification
        verifier = HostBoundDeliveryWitnessVerifier(signer, recipients, max_age_seconds=300, clock=lambda: 1001)
        self.assertEqual("agent", verifier.verify_delivery(witness, identity).principal_id)
        openssl_path = Path(openssl).resolve(strict=True)
        configured = _compose_delivery_witness(
            {"public_key_path": str(public), "public_key_sha256": sha256_bytes(public.read_bytes()),
             "max_age_seconds": 300}, str(openssl_path), sha256_bytes(openssl_path.read_bytes()),
            SimpleNamespace(key_sha256="0" * 64), recipient_verifier=recipients)
        configured.clock = lambda: 1001
        self.assertEqual("agent", configured.verify_delivery(witness, identity).principal_id)
        with self.assertRaises(AuthorityError):
            _compose_delivery_witness(None, str(openssl_path), "0" * 64, None, recipient_verifier=recipients)

    def test_recipient_authority_fences_delivery_and_serializes_revocation(self):
        from ub_execute.context_bundle.codex_recipient_authority import CodexRecipientAuthority
        executable, digest = self.server()
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        channel.start()
        page = {"text": "approved context"}
        identity = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                    "packet_sha256": "b" * 64, "page_bytes": 1024, "principal_id": "agent",
                    "issuer": "host", "page_index": 0, "page_sha256": sha256_bytes(canonical_json(page))}
        identity_sha = sha256_bytes(canonical_json(identity))
        host_state = SimpleNamespace(current=True, active=False)

        class Dependencies:
            @contextmanager
            def admit_binding(inner_self, supplied, thread_id):
                self.assertFalse(host_state.active, "A nested dependency lease would deadlock a real host.")
                host_state.active = True
                try:
                    yield SimpleNamespace(guarantee="through_operation", identity_sha256=sha256_bytes(canonical_json(supplied)),
                                          thread_id=thread_id, current=lambda: host_state.current)
                finally:
                    host_state.active = False

        class Signer:
            def sign(self, message):
                return hmac.digest(b"test-only-key", message, "sha512")
            def verify(self, message, signature):
                return hmac.compare_digest(signature, hmac.digest(b"test-only-key", message, "sha512"))

        signer = Signer()
        authority = CodexRecipientAuthority(Dependencies(), signer, max_bindings=1, max_witnesses=1,
                                            max_witnesses_per_binding=1)
        authority.bind(identity, page, channel, "thread-test")
        observer = authority.observer(identity_sha, clock=lambda: 1000)
        witness = observer.deliver(identity, page)
        self.log.write_text("no second delivery")
        with self.assertRaisesRegex(AuthorityError, "delivery limit"):
            observer.deliver(identity, page)
        self.assertEqual("no second delivery", self.log.read_text())
        verifier = HostBoundDeliveryWitnessVerifier(signer, authority, max_age_seconds=300, clock=lambda: 1001)
        attempted, completed = threading.Event(), threading.Event()
        def revoke():
            attempted.set()
            authority.revoke(identity_sha)
            completed.set()
        with verifier.delivery_verification_lease(witness, identity) as lease:
            self.assertTrue(lease.current())
            self.assertEqual("agent", verifier.verify_delivery(witness, identity).principal_id)
            with self.assertRaises(AuthorityError):
                authority.revoke(identity_sha)
            worker = threading.Thread(target=revoke)
            worker.start()
            self.assertTrue(attempted.wait(2))
            self.assertFalse(completed.wait(0.1))
        worker.join(timeout=2)
        self.assertTrue(completed.is_set())
        self.assertEqual({}, authority._witnesses)
        self.assertEqual({}, authority._witnesses_by_generation)
        self.assertFalse(lease.current())
        with self.assertRaises(AuthorityError):
            verifier.verify_delivery(witness, identity)
        with self.assertRaises(AuthorityError):
            verifier.verify_historical_delivery(witness, identity)
        with self.assertRaises(AuthorityError):
            authority.bind(identity, page, channel, "thread-test")
        with self.assertRaisesRegex(AuthorityError, "binding limit"):
            authority.bind({**identity, "task_id": "another-task"}, page, channel, "thread-test")
        restarted = CodexRecipientAuthority(Dependencies(), signer)
        restarted.bind(identity, page, channel, "thread-test")
        restarted_verifier = HostBoundDeliveryWitnessVerifier(signer, restarted, max_age_seconds=300,
                                                               clock=lambda: 1001)
        with self.assertRaises(AuthorityError):
            restarted_verifier.verify_delivery(witness, identity)

    def test_recipient_authority_keeps_failed_channel_cleanup_fenced_and_retryable(self):
        from ub_execute.context_bundle.codex_recipient_authority import CodexRecipientAuthority
        page = {"text": "context"}
        identity = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                    "packet_sha256": "b" * 64, "page_bytes": 1024, "principal_id": "agent",
                    "issuer": "host", "page_index": 0, "page_sha256": sha256_bytes(canonical_json(page))}
        identity_sha = sha256_bytes(canonical_json(identity))

        class Dependencies:
            @contextmanager
            def admit_binding(inner_self, supplied, thread_id):
                yield SimpleNamespace(guarantee="through_operation", identity_sha256=sha256_bytes(canonical_json(supplied)),
                                      thread_id=thread_id, current=lambda: True)
        class Channel:
            calls = 0
            def thread_is_current(self, thread):
                return thread == "thread-test"
            def inject_context_for_thread(self, *args):
                raise AssertionError("No delivery is expected.")
            def close(self):
                self.calls += 1
                if self.calls == 1:
                    raise RuntimeError("Cleanup failed.")
        signer = SimpleNamespace(sign=lambda message: b"x" * 64, verify=lambda message, signature: True)
        authority, channel = CodexRecipientAuthority(Dependencies(), signer), Channel()
        authority.bind(identity, page, channel, "thread-test")
        with self.assertRaises(RuntimeError):
            authority.close_channel(identity_sha)
        with self.assertRaises(AuthorityError):
            with authority.admit_delivery(identity_sha):
                pass
        authority.close_channel(identity_sha)
        self.assertEqual(2, channel.calls)

    def test_recipient_authority_discards_witness_when_dependency_release_fails(self):
        from ub_execute.context_bundle.codex_recipient_authority import CodexRecipientAuthority
        page = {"text": "context"}
        identity = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                    "packet_sha256": "b" * 64, "page_bytes": 1024, "principal_id": "agent",
                    "issuer": "host", "page_index": 0, "page_sha256": sha256_bytes(canonical_json(page))}
        digest = sha256_bytes(canonical_json(identity))
        state = SimpleNamespace(fail_release=False)
        class Dependencies:
            @contextmanager
            def admit_binding(inner_self, supplied, thread):
                yield SimpleNamespace(guarantee="through_operation", identity_sha256=digest,
                                      thread_id=thread, current=lambda: True)
                if state.fail_release:
                    raise AuthorityError("Dependency release failed.")
        class Channel:
            def thread_is_current(self, thread):
                return thread == "thread-test"
            def inject_context_for_thread(self, *args):
                raise AssertionError("No delivery is expected.")
        signer = SimpleNamespace(sign=lambda message: b"x" * 64, verify=lambda message, signature: True)
        authority = CodexRecipientAuthority(Dependencies(), signer, max_witnesses=1)
        channel = Channel()
        state.fail_release = True
        with self.assertRaises(AuthorityError):
            authority.bind(identity, page, channel, "thread-test")
        self.assertEqual({}, authority._bindings)
        state.fail_release = False
        authority.bind(identity, page, channel, "thread-test")
        state.fail_release = True
        with self.assertRaises(AuthorityError):
            with authority.admit_delivery(digest) as lease:
                lease.record_witness("witness-1")
        self.assertEqual({}, authority._witnesses)
        self.assertEqual({}, authority._witnesses_by_generation)
        state.fail_release = False
        with authority.admit_delivery(digest) as lease:
            lease.record_witness("witness-2")

    def test_observer_delivers_exact_source_artifact_to_bound_thread(self):
        from ub_execute.context_bundle.codex_recipient_authority import CodexRecipientAuthority
        executable, digest = self.server()
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        channel.start()
        raw = b"source text\nwith exact bytes"
        identity = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                    "packet_sha256": "b" * 64, "page_bytes": 1024, "principal_id": "agent", "issuer": "host",
                    "source_ref": {"id": "source-1", "revision": 1, "kind": "source", "schema_version": 1,
                                   "content_sha256": "c" * 64},
                    "artifact_ref": {"digest": sha256_bytes(raw), "media_type": "text/plain", "byte_length": len(raw)}}
        class Dependencies:
            @contextmanager
            def admit_binding(inner_self, supplied, thread):
                yield SimpleNamespace(guarantee="through_operation", identity_sha256=sha256_bytes(canonical_json(supplied)),
                                      thread_id=thread, current=lambda: True)
        class Signer:
            def sign(self, message):
                return hmac.digest(b"test-only-key", message, "sha512")
            def verify(self, message, signature):
                return hmac.compare_digest(signature, hmac.digest(b"test-only-key", message, "sha512"))
        signer = Signer()
        authority = CodexRecipientAuthority(Dependencies(), signer)
        with self.assertRaises(AuthorityError):
            authority.bind_source(identity, b"changed", channel, "thread-test")
        authority.bind_source(identity, raw, channel, "thread-test")
        observer = authority.observer(sha256_bytes(canonical_json(identity)), clock=lambda: 1000)
        with self.assertRaises(AuthorityError):
            observer.deliver_source(identity, b"changed")
        witness = observer.deliver_source(identity, raw)
        verifier = HostBoundDeliveryWitnessVerifier(signer, authority, max_age_seconds=300, clock=lambda: 1001)
        self.assertEqual("agent", verifier.verify_delivery(witness, identity).principal_id)
        delivered = json.loads(self.log.read_text())["items"][0]["content"][0]["text"]
        envelope = json.loads(delivered)
        self.assertEqual("spec-relay-injected-source-v1", envelope["schema"])
        self.assertEqual({"encoding": "utf-8", "text": raw.decode()}, envelope["content"])
        self.assertEqual(identity, envelope["identity"])

    def test_mcp_observes_authorized_pages_and_sources_through_host_bindings(self):
        from unittest.mock import patch
        from ub_execute.context_bundle.authority import VerifiedPrincipal
        from ub_execute.context_bundle.codex_recipient_authority import CodexRecipientAuthority
        from ub_execute.context_bundle.host_event_admission import LocalRecipientBindingAdmission
        from ub_execute.context_bundle.host_event_service import HostRecipientReadRegistry, prepare_host_recipient
        from ub_execute.runtime import Runtime
        from ub_execute.tools import call
        executable, digest = self.server()
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
        self.addCleanup(channel.close)
        channel.start()
        content, raw = {"text": "task context"}, b"required source"
        base = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                "packet_sha256": "b" * 64, "page_bytes": 1024, "principal_id": "agent", "issuer": "host"}
        page_identity = {**base, "page_index": 0, "page_sha256": sha256_bytes(canonical_json(content))}
        source_ref = {"id": "source-1", "revision": 1, "kind": "source", "schema_version": 1,
                      "content_sha256": "c" * 64}
        artifact_ref = {"digest": sha256_bytes(raw), "media_type": "text/plain", "byte_length": len(raw)}
        source_identity = {**base, "source_ref": source_ref, "artifact_ref": artifact_ref}
        class Dependencies:
            @contextmanager
            def admit_binding(inner_self, supplied, thread):
                yield SimpleNamespace(guarantee="through_operation", identity_sha256=sha256_bytes(canonical_json(supplied)),
                                      thread_id=thread, current=lambda: True)
        class Signer:
            def sign(self, message):
                return hmac.digest(b"test-only-key", message, "sha512")
            def verify(self, message, signature):
                return hmac.compare_digest(signature, hmac.digest(b"test-only-key", message, "sha512"))
        class ReadHost:
            current = True
            @contextmanager
            def admit_observed_read(inner_self, kind, request):
                yield SimpleNamespace(guarantee="logical_token_through_delivery",
                    request_sha256=sha256_bytes(canonical_json({"kind": kind, "request": request})),
                    recipient_principal_id="agent", recipient_issuer="host",
                    current=lambda: inner_self.current)
        signer, reads = Signer(), ReadHost()
        registry = HostRecipientReadRegistry()
        admission = object.__new__(LocalRecipientBindingAdmission)
        admission.admit_binding = Dependencies().admit_binding
        admission.resolve_authorized_read = registry.resolve
        authority = CodexRecipientAuthority(admission, signer)
        witness_verifier = HostBoundDeliveryWitnessVerifier(signer, authority, max_age_seconds=300)
        runtime = Runtime(self.root / "runtime", context_delivery_verifier=witness_verifier,
                          context_recipient_authority=authority, context_observed_read_host=reads)
        admission.planning = SimpleNamespace(runtime=runtime)
        principal = VerifiedPrincipal("agent", "host")
        provider = SimpleNamespace(verify_receipt=lambda receipt: principal)
        verifier = SimpleNamespace(_host_verifier=provider)
        packet = SimpleNamespace(task_id="task")
        source = SimpleNamespace(reference=lambda: SimpleNamespace(to_mapping=lambda: source_ref))
        page_request = {"stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                        "packet_sha256": "b" * 64, "page_index": 0, "page_bytes": 1024,
                        "target": {}, "operation_id": "page-read", "receipt": {}}
        source_request = {"stream": "plan", "source_id": "source-1", "revision_sha256": "a" * 64,
                          "target": {}, "operation_id": "source-read", "receipt": {}}
        page_result = {**page_identity, "content": content}
        source_result = {"source_ref": source_ref, "artifact_ref": artifact_ref,
                         "revision_sha256": "a" * 64, "content": raw.decode()}
        page_call = {"run_id": "run", "page": page_request}
        source_call = {"run_id": "run", "task_id": "task", "packet_sha256": "b" * 64,
                       "page_bytes": 1024, "source": source_request}
        with patch("ub_execute.context_bundle.public_observer._base",
                   return_value=(verifier, principal, base, "stream", object(), packet, object(), object())), \
             patch("ub_execute.context_bundle.public_observer._source_records", return_value={"source-1": source}), \
             patch.object(runtime, "context_task_page", return_value=page_result), \
             patch.object(runtime, "context_source_read", return_value=source_result):
            with self.assertRaises(AuthorityError):
                prepare_host_recipient(runtime, HostRecipientReadRegistry(), channel,
                                       "thread-test", "page", page_call)
            self.assertEqual({}, authority._bindings)
            self.assertEqual(page_identity, prepare_host_recipient(
                runtime, registry, channel, "thread-test", "page", page_call)["identity"])
            self.assertEqual(source_identity, prepare_host_recipient(
                runtime, registry, channel, "thread-test", "source", source_call)["identity"])
            self.assertEqual(page_request, registry.resolve(page_identity, "thread-test")["request"])
            page_witness = call(runtime, "context_observe_page", {"request": page_call})
            self.assertEqual(principal, witness_verifier.verify_delivery(page_witness["witness"], page_identity))
            source_witness = call(runtime, "context_observe_source", {"request": source_call})
            self.assertEqual(principal, witness_verifier.verify_delivery(source_witness["witness"], source_identity))
            second = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model", launcher=FakeLauncher())
            self.addCleanup(second.close)
            second.start()
            changed_content = {"text": "another page"}
            changed_page = {**page_result, "content": changed_content,
                            "page_sha256": sha256_bytes(canonical_json(changed_content))}
            def expire_on_final_receipt(_receipt):
                reads.current = False
                return principal
            with patch.object(runtime, "context_task_page", return_value=changed_page), \
                 patch.object(provider, "verify_receipt", side_effect=expire_on_final_receipt):
                with self.assertRaises(AuthorityError):
                    prepare_host_recipient(runtime, registry, second, "thread-test", "page", page_call)
            self.assertFalse(second.thread_is_current("thread-test"))
            reads.current = False
            self.log.write_text("no delivery")
            with self.assertRaises(AuthorityError):
                call(runtime, "context_observe_page", {"request": page_call})
            self.assertEqual("no delivery", self.log.read_text())
            reads.current = True
            def expire_during_read(_request):
                reads.current = False
                return page_result
            with patch.object(runtime, "context_task_page", side_effect=expire_during_read):
                with self.assertRaises(AuthorityError):
                    call(runtime, "context_observe_page", {"request": page_call})
            self.assertEqual("no delivery", self.log.read_text())
            reads.current = True
            with patch("ub_execute.context_bundle.public_observer._source_records", return_value={}), \
                 patch.object(runtime, "context_source_read") as source_read:
                with self.assertRaises(ValidationError):
                    call(runtime, "context_observe_source", {"request": source_call})
                source_read.assert_not_called()
            original_inject = channel.inject_context_for_thread
            def expire_after_insertion(*args):
                observation = original_inject(*args)
                reads.current = False
                return observation
            with patch.object(channel, "inject_context_for_thread", side_effect=expire_after_insertion):
                with self.assertRaises(AuthorityError):
                    call(runtime, "context_observe_page", {"request": page_call})
            self.assertFalse(channel.thread_is_current("thread-test"))
            with self.assertRaises(AuthorityError):
                witness_verifier.verify_delivery(page_witness["witness"], page_identity)

    def test_binary_source_payload_is_rejected_before_delivery(self):
        from ub_execute.context_bundle.codex_source_payload import source_content
        from ub_execute.context_bundle.errors import ValidationError
        raw = b"\xff\x00binary"
        with self.assertRaisesRegex(ValidationError, "UTF-8"):
            source_content(raw)

    def _delivery_set_fixture(self, *, count=2, max_age=300):
        from ub_execute.context_bundle.codex_recipient_authority import CodexRecipientAuthority

        executable, digest = self.server()
        channel = CodexHostChannel(executable, digest, cwd=self.root, model="fixture-model",
                                   launcher=FakeLauncher())
        self.addCleanup(channel.close)
        thread_id = channel.start()
        dependency_states = []

        class Dependencies:
            @contextmanager
            def admit_binding(_self, identity, supplied_thread):
                state = {"current": True}
                dependency_states.append((identity, supplied_thread, state))
                yield SimpleNamespace(
                    guarantee="through_operation",
                    identity_sha256=sha256_bytes(canonical_json(identity)),
                    thread_id=supplied_thread,
                    current=lambda: state["current"],
                )

        class Signer:
            def sign(_self, message):
                return hmac.digest(b"delivery-set-test-key", message, "sha512")

            def verify(_self, message, signature):
                return hmac.compare_digest(
                    signature, hmac.digest(b"delivery-set-test-key", message, "sha512"))

        clock = [1000]
        signer = Signer()
        authority = CodexRecipientAuthority(Dependencies(), signer, clock=lambda: clock[0],
                                            max_delivery_age_seconds=max_age)
        members = []
        for index in range(count):
            content = {"text": f"page-{index}"}
            identity = {
                "run_id": "run-set", "stream": "plan-set", "task_id": "task-set",
                "revision_sha256": "a" * 64, "packet_sha256": "b" * 64,
                "page_bytes": 1024, "principal_id": "agent-set", "issuer": "host-set",
                "page_index": index, "page_sha256": sha256_bytes(canonical_json(content)),
            }
            authority.bind(identity, content, channel, thread_id)
            digest_key = sha256_bytes(canonical_json(identity))
            witness = authority.observer(digest_key, clock=lambda: clock[0]).deliver(identity, content)
            members.append({"identity": identity, "witness": witness})
        return authority, channel, members, dependency_states, clock, signer

    def test_delivery_observer_default_lifetime_matches_configured_verifier_limit(self):
        authority, _channel, members, _dependencies, _clock, _signer = self._delivery_set_fixture(max_age=60)
        self.assertTrue(all(member["witness"]["expires_at"] - member["witness"]["issued_at"] <= 60
                            for member in members))
        with authority.admit_delivery_set(members) as lease:
            self.assertTrue(lease.current())
        explicit = authority.observer(sha256_bytes(canonical_json(members[0]["identity"])),
                                       lifetime_seconds=300)
        self.assertIsInstance(explicit, CodexDeliveryObserver)

    def test_delivery_set_holds_all_exact_witnesses_and_dependencies(self):
        authority, _channel, members, dependency_states, _clock, _signer = self._delivery_set_fixture()
        dependency_states.clear()
        with authority.admit_delivery_set(members) as lease:
            self.assertTrue(lease.current())
            self.assertEqual(2, len(dependency_states))
            for member in members:
                self.assertTrue(authority.verify_delivery_witness(
                    member["identity"], member["witness"]["thread_id"],
                    member["witness"]["witness_id"], historical=False))
            with self.assertRaisesRegex(AuthorityError, "active lease"):
                authority.revoke(sha256_bytes(canonical_json(members[0]["identity"])))
        self.assertFalse(lease.current())
        self.assertEqual({}, authority._active)

    def test_delivery_set_rejects_missing_revoked_and_wrong_thread_witnesses(self):
        authority, _channel, members, _dependencies, _clock, signer = self._delivery_set_fixture()
        first_identity = members[0]["identity"]
        first_digest = sha256_bytes(canonical_json(first_identity))
        authority._witnesses.pop(members[0]["witness"]["witness_id"])
        with self.assertRaisesRegex(AuthorityError, "missing, revoked"):
            with authority.admit_delivery_set(members):
                self.fail("A missing retained witness must fail closed.")

        authority._witnesses[members[0]["witness"]["witness_id"]] = authority._bindings[first_digest]
        authority.revoke(first_digest)
        with self.assertRaisesRegex(AuthorityError, "missing, revoked"):
            with authority.admit_delivery_set(members):
                self.fail("A revoked binding must fail closed.")

        authority2, _channel2, wrong_thread_members, _deps2, _clock2, signer2 = self._delivery_set_fixture()
        witness = dict(wrong_thread_members[0]["witness"])
        witness["thread_id"] = "another-thread"
        claims = {key: value for key, value in witness.items() if key != "signature"}
        witness["signature"] = base64.b64encode(
            signer2.sign(b"spec-relay/host-delivery-witness/v2\0" + canonical_json(claims))
        ).decode("ascii")
        changed = [{**wrong_thread_members[0], "witness": witness}, wrong_thread_members[1]]
        with self.assertRaisesRegex(AuthorityError, "one run, task, packet, principal, and thread"):
            with authority2.admit_delivery_set(changed):
                self.fail("A differently signed thread must not enter the set.")

    def test_delivery_set_fails_when_one_dependency_or_clock_becomes_stale(self):
        authority, _channel, members, dependencies, clock, _signer = self._delivery_set_fixture()
        dependencies.clear()
        with self.assertRaisesRegex(AuthorityError, "changed during the operation"):
            with authority.admit_delivery_set(members) as lease:
                self.assertTrue(lease.current())
                dependencies[1][2]["current"] = False
                self.assertFalse(lease.current())

        authority2, _channel2, members2, dependencies2, clock2, _signer2 = self._delivery_set_fixture()
        dependencies2.clear()
        with self.assertRaisesRegex(AuthorityError, "changed during the operation"):
            with authority2.admit_delivery_set(members2) as lease:
                clock2[0] = 999
                self.assertFalse(lease.current())


if __name__ == "__main__":
    unittest.main()
