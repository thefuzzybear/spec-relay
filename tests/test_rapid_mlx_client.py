"""Loopback transport and host-authorized indexing tests."""

from contextlib import closing

import hashlib
import ctypes
import os
import http.client
import socket
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.identity import RecordRef
from ub_execute.context_bundle.rapid_mlx import RapidMlxEmbeddingClient, RapidMlxHostAttestation
from ub_execute.context_bundle.retrieval import (AuthorizedIndexBuilder, IndexBuildRequestV1, IndexInputV1,
    MlxAdapterStatusV1, RetrievalNamespaceV1, RetrievalPermitV1, RetrievalProfileV1, SQLiteRetrievalIndex)
from ub_execute.runtime import Runtime


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    requests = []
    model_override = None
    vector_override = None
    delay = 0
    trickle = False

    def do_POST(self):
        value = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.requests.append((self.path, value))
        if self.delay:
            time.sleep(self.delay)
        payload = json.dumps({"object": "list", "model": self.model_override or value["model"],
            "data": [{"object": "embedding", "index": i, "embedding": self.vector_override or [1.0, 0.0, 0.0]}
                     for i in reversed(range(len(value["input"])))],
            "usage": {"prompt_tokens": 2, "total_tokens": 2}}).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.trickle:
                for byte in payload:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                    time.sleep(0.01)
            else:
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *args):
        pass


class Attestor:
    def __init__(self, profile, server):
        self.profile, self.server, self.port, self.enabled = profile, server, server.server_port, True
        self.connection_allowed = True
        self.locked_model_directory = None

    def attest(self, profile):
        return RapidMlxHostAttestation(MlxAdapterStatusV1(
            "ready" if self.enabled else "unavailable", profile.sha256, profile.model_id,
            profile.dimension, profile.max_batch), "127.0.0.1", self.port,
            profile.max_query_tokens, "error", True, self.locked_model_directory)

    def open_connection(self, profile, host, port, deadline):
        owner = self
        class Lease:
            lease_guarantee = "through_response"
            def __enter__(inner):
                inner.connection = http.client.HTTPConnection(host, port, timeout=max(0.01, deadline - time.monotonic()))
                inner.connection.connect()
                inner.socket = inner.connection.sock
                return inner
            def check(inner, requested, address, requested_port):
                return (owner.enabled and owner.connection_allowed and requested == owner.profile
                        and address == "127.0.0.1" and requested_port == owner.port
                        and owner.server.socket.fileno() >= 0)
            def abort(inner):
                try:
                    inner.socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                inner.connection.close()
            def __exit__(inner, *args):
                inner.connection.close()
        return Lease()


class RapidMlxClientTest(unittest.TestCase):
    def setUp(self):
        Handler.requests, Handler.model_override, Handler.vector_override, Handler.delay, Handler.trickle = [], None, None, 0, False
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.profile = RetrievalProfileV1("test", "pinned-local-model", sha("weights"), sha("tokenizer"),
            sha("inference"), "l2_unit_v1", 3, "title: none | text: ", "task: code | query: ",
            "task: search | query: ", sha("chunker"), max_batch=2, timeout_ms=1000)
        self.attestor = Attestor(self.profile, self.server)
        self.client = RapidMlxEmbeddingClient(self.profile, host="127.0.0.1", port=self.server.server_port,
                                               attestor=self.attestor)

    def test_real_http_request_uses_documented_endpoint_and_exact_profile(self):
        result = self.client.embed_batch(["one", "two"], prefix=self.profile.document_prefix,
            max_tokens=self.profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        self.assertEqual(((1.0, 0.0, 0.0), (1.0, 0.0, 0.0)), result)
        path, request = Handler.requests[0]
        self.assertEqual("/v1/embeddings", path)
        self.assertEqual([self.profile.document_prefix + "one", self.profile.document_prefix + "two"], request["input"])
        self.assertEqual(self.profile.model_id, request["model"])
        self.assertEqual(3, request["dimensions"])
        Handler.model_override = "other-model"
        with self.assertRaises(AuthorityError):
            self.client.embed_batch(["one"], prefix=self.profile.document_prefix,
                max_tokens=self.profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        Handler.model_override = None
        Handler.vector_override = [0.0, 0.0, 0.0]
        with self.assertRaises(AuthorityError):
            self.client.embed_batch(["one"], prefix=self.profile.document_prefix,
                max_tokens=self.profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        self.attestor.enabled = False
        with self.assertRaises(AuthorityError):
            self.client.status()

    def test_local_model_wire_identity_matches_attested_directory(self):
        locked = "/synthetic/model-directory"
        self.attestor.locked_model_directory = locked
        Handler.model_override = locked
        client = RapidMlxEmbeddingClient(self.profile, host="127.0.0.1", port=self.server.server_port,
            attestor=self.attestor, locked_model_directory=locked)
        result = client.embed_batch(["one"], prefix=self.profile.document_prefix,
            max_tokens=self.profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        self.assertEqual(((1.0, 0.0, 0.0),), result)
        self.assertEqual("default", Handler.requests[-1][1]["model"])
        Handler.model_override = "/synthetic/other-model"
        with self.assertRaises(AuthorityError):
            client.embed_batch(["one"], prefix=self.profile.document_prefix,
                max_tokens=self.profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        self.attestor.locked_model_directory = "/synthetic/other-model"
        count = len(Handler.requests)
        with self.assertRaises(AuthorityError):
            client.embed_batch(["private"], prefix=self.profile.document_prefix,
                max_tokens=self.profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        self.assertEqual(count, len(Handler.requests))

    def test_host_attestation_must_remain_current_during_request(self):
        Handler.delay = 0.1
        timer = threading.Timer(0.02, lambda: setattr(self.attestor, "enabled", False))
        timer.start()
        self.addCleanup(timer.cancel)
        with self.assertRaises(AuthorityError):
            self.client.embed_batch(["one"], prefix=self.profile.document_prefix,
                max_tokens=self.profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)

    def test_connection_lease_rejection_sends_no_text(self):
        self.attestor.connection_allowed = False
        with self.assertRaises(AuthorityError):
            self.client.embed_batch(["private"], prefix=self.profile.document_prefix,
                max_tokens=self.profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        self.assertEqual([], Handler.requests)

    def test_replaced_listener_is_rejected_before_sending_text(self):
        outer = self
        class ReplacedAttestor(Attestor):
            def open_connection(inner, profile, host, port, deadline):
                inner.server.shutdown()
                inner.server.server_close()
                replacement = ThreadingHTTPServer((host, port), Handler)
                replacement.daemon_threads = True
                threading.Thread(target=replacement.serve_forever, daemon=True).start()
                outer.addCleanup(replacement.server_close)
                outer.addCleanup(replacement.shutdown)
                return super().open_connection(profile, host, port, deadline)
        attestor = ReplacedAttestor(self.profile, self.server)
        client = RapidMlxEmbeddingClient(self.profile, host="127.0.0.1", port=self.server.server_port,
                                         attestor=attestor)
        with self.assertRaises(AuthorityError):
            client.embed_batch(["private"], prefix=self.profile.document_prefix,
                max_tokens=self.profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        self.assertEqual([], Handler.requests)

    def test_absolute_deadline_interrupts_trickle_response_and_releases_slot(self):
        Handler.trickle = True
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.client.embed_batch(["one"], prefix=self.profile.document_prefix,
                max_tokens=self.profile.max_query_tokens, timeout_ms=120, cancellation=lambda: False)
        self.assertLess(time.monotonic() - started, 0.7)
        self.assertTrue(self.client._slot.acquire(timeout=0.5))
        self.client._slot.release()

    def test_authorized_source_build_publishes_searchable_index(self):
        namespace = RetrievalNamespaceV1("project", "bundle", "run", sha("baseline"))
        ref = RecordRef("REC-1", 1, "domain_concept", 1, sha("record"))
        item = IndexInputV1(namespace, ref, "revision-1", "accepted", "approved", "spec:1", "source text")
        class Loader:
            calls = 0
            def load_index_inputs(inner, request):
                inner.calls += 1
                return (item,)
        class BuildLease:
            lease_guarantee = "through_publish"
            def __init__(inner, request, profile):
                inner.request, inner.profile = request, profile
            def __enter__(inner):
                return inner
            def __exit__(inner, *args):
                pass
            def check(inner, request, profile):
                return authority.allowed and request == inner.request and profile == inner.profile
        class BuildAuthority:
            allowed = True
            def authorize_index(inner, request, profile):
                return BuildLease(request, profile) if inner.allowed else None
        class SourceAuthority:
            def require_indexable(inner, value):
                if value != item:
                    raise AuthorityError("Source is not authorized.")
        class Admission:
            def require_admitted(inner, profile, generation):
                if profile != self.profile:
                    raise AuthorityError("Profile is not admitted.")
        loader, authority = Loader(), BuildAuthority()
        with tempfile.TemporaryDirectory() as temporary:
            index = SQLiteRetrievalIndex(Path(temporary) / "index.sqlite3")
            builder = AuthorizedIndexBuilder(profile=self.profile, embedder=self.client, admission=Admission(),
                input_authority=SourceAuthority(), writer=index, source_loader=loader, build_authorizer=authority)
            request = IndexBuildRequestV1(namespace, (ref,))
            authority.allowed = False
            with self.assertRaises(AuthorityError):
                builder.build(request)
            self.assertEqual(0, loader.calls)
            authority.allowed = True
            runtime = Runtime(temporary, context_index_builder=builder)
            result = runtime.context_index_build({"namespace": namespace.__dict__, "source_refs": [ref.to_mapping()],
                                                   "expected_active_generation": None})
            generation = result["generation_id"]
            from ub_execute.context_bundle.retrieval import RetrievalRequestV1
            snapshot = index.search_snapshot(RetrievalRequestV1(namespace, generation, "source", "document"),
                                             frozenset({"exact", "fts5", "dense"}), 10)
            self.assertEqual("ready", snapshot.semantic_state)
            self.assertEqual(ref, snapshot.records[0].ref)
            self.assertEqual((1.0, 0.0, 0.0), snapshot.records[0].vector)
            from ub_execute.context_bundle.retrieval import HybridContextRetriever
            class SearchAuthority:
                def authorize(inner, request):
                    return RetrievalPermitV1(namespace, generation, frozenset({"exact", "fts5", "dense"}),
                                             10, time.monotonic() + 60)
            retriever = HybridContextRetriever(profile=self.profile, authorizer=SearchAuthority(), index=index,
                embedder=self.client, admission=Admission(), source_is_current=lambda record: record.ref == ref)
            result = retriever.search(RetrievalRequestV1(namespace, generation, "source", "document",
                                                         require_semantic=True))
            self.assertEqual("hybrid", result.retrieval_mode)
            self.assertEqual(ref, result.hits[0].record.ref)
            self.assertEqual(self.profile.document_query_prefix + "source", Handler.requests[-1][1]["input"][0])
            with self.assertRaises(AuthorityError):
                runtime.context_index_build({"namespace": namespace.__dict__, "source_refs": [ref.to_mapping()],
                                             "expected_active_generation": None})
            class RevokedSource:
                calls = 0
                def require_indexable(inner, value):
                    inner.calls += 1
                    if inner.calls == 3:
                        raise AuthorityError("Source approval was revoked.")
            revoked = AuthorizedIndexBuilder(profile=self.profile, embedder=self.client, admission=Admission(),
                input_authority=RevokedSource(), writer=index, source_loader=loader, build_authorizer=authority)
            with self.assertRaisesRegex(AuthorityError, "revoked"):
                revoked.build(IndexBuildRequestV1(namespace, (ref,), generation))
            self.assertEqual(ref, index.search_snapshot(
                RetrievalRequestV1(namespace, generation, "source", "document"),
                frozenset({"fts5"}), 10).records[0].ref)


class NativeExchangeProtocolTest(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("UB_NATIVE_TEST_ROOT"), "needs a private test directory")
    def test_native_library_swap_during_load_is_rejected(self):
        from unittest.mock import patch
        from ub_execute.context_bundle.native_mlx_host import _NativeAPI
        root = Path(tempfile.mkdtemp(prefix="native-library-test-", dir=os.environ["UB_NATIVE_TEST_ROOT"]))
        library = root / "synthetic.dylib"
        library.write_bytes(b"original synthetic library")
        expected = hashlib.sha256(library.read_bytes()).hexdigest()
        def replace_during_load(path):
            library.rename(root / "original.dylib")
            library.write_bytes(b"changed synthetic library")
            return object()
        with patch("ub_execute.context_bundle.native_mlx_host.ctypes.CDLL", side_effect=replace_during_load):
            with self.assertRaises(AuthorityError):
                _NativeAPI(library, expected)

    @unittest.skipUnless(os.environ.get("UB_NATIVE_TEST_LIBRARY"), "needs the test-only native fixture library")
    def test_python_exchange_with_sandboxed_native_worker(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.native_mlx_host import _NativeAPI, _NativeExchange
        library = Path(os.environ["UB_NATIVE_TEST_LIBRARY"])
        api = _NativeAPI(library, hashlib.sha256(library.read_bytes()).hexdigest())
        fixture = api.library.sr_test_fixture
        fixture.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint16)]
        fixture.restype = ctypes.c_int
        session, port = ctypes.c_uint64(), ctypes.c_uint16()
        self.assertEqual(0, fixture(ctypes.byref(session), ctypes.byref(port)))
        self.addCleanup(api.library.sr_engine_stop, session.value)
        locked = str(Path(os.environ["UB_NATIVE_TEST_ROOT"]) / f"ready-ffi-python-{os.getpid()}" / "model")
        profile = RetrievalProfileV1("test", "canonical-model", sha("weights"), sha("tokenizer"),
            sha("inference"), "l2_unit_v1", 3, "doc: ", "code: ", "query: ", sha("chunking"), max_batch=1)
        owner = SimpleNamespace(profile=profile, spec=SimpleNamespace(port=port.value), session=session.value, api=api,
            current=lambda: api.library.sr_engine_check(session.value) == 0)
        class Host:
            def attest(self, requested):
                if not owner.current(): raise AuthorityError("The synthetic worker is not ready.")
                return RapidMlxHostAttestation(MlxAdapterStatusV1("ready", profile.sha256, profile.model_id, 3, 1),
                    "127.0.0.1", port.value, profile.max_query_tokens, "error", True, locked)
            def open_connection(self, requested, address, requested_port, deadline):
                return _NativeExchange(owner, deadline)
        client = RapidMlxEmbeddingClient(profile, host="127.0.0.1", port=port.value,
                                        attestor=Host(), locked_model_directory=locked)
        result = client.embed_batch(["synthetic"], prefix=profile.document_prefix,
            max_tokens=profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
        self.assertEqual(((1.0, 0.0, 0.0),), result)
        original = api.read
        def revoke_after_read(lease, capacity):
            data = original(lease, capacity)
            api.library.sr_engine_exchange_close(lease)
            return data
        api.read = revoke_after_read
        with self.assertRaises(AuthorityError):
            client.embed_batch(["synthetic"], prefix=profile.document_prefix,
                max_tokens=profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)

    def test_private_exchange_uses_locked_model_and_discards_revoked_response(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.native_mlx_host import _NativeExchange
        profile = RetrievalProfileV1("test", "canonical-model", sha("weights"), sha("tokenizer"),
            sha("inference"), "l2_unit_v1", 3, "doc: ", "code: ", "query: ", sha("chunking"), max_batch=1)
        locked = "/synthetic/locked-model"
        class Library:
            valid = True
            def sr_engine_exchange_check(self, lease): return 0 if self.valid else -1
            def sr_engine_exchange_close(self, lease): return 0
        class API:
            def __init__(self):
                self.library, self.payload, self.parts, self.revoke = Library(), None, [], False
            def open(self, session, payload, timeout):
                self.payload = json.loads(payload)
                body = json.dumps({"object":"list", "model":locked, "data":[
                    {"object":"embedding", "index":0, "embedding":[1,0,0]}]}).encode()
                self.parts = [b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body]
                return 7
            def read(self, lease, capacity):
                if not self.parts: return b""
                part = self.parts.pop(0)
                if self.revoke: self.library.valid = False
                return part
        api = API()
        owner = SimpleNamespace(profile=profile, spec=SimpleNamespace(port=12345), session=1, api=api,
                                current=lambda: api.library.valid)
        class Host:
            def attest(self, requested):
                return RapidMlxHostAttestation(MlxAdapterStatusV1("ready", profile.sha256, profile.model_id, 3, 1),
                    "127.0.0.1", 12345, profile.max_query_tokens, "error", True, locked)
            def open_connection(self, requested, address, port, deadline):
                return _NativeExchange(owner, deadline)
        client = RapidMlxEmbeddingClient(profile, host="127.0.0.1", port=12345, attestor=Host(),
                                        locked_model_directory=locked)
        self.assertEqual(((1.0, 0.0, 0.0),), client.embed_batch(["one"], prefix=profile.document_prefix,
            max_tokens=profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False))
        self.assertEqual("default", api.payload["model"])
        api.revoke = True
        with self.assertRaises(AuthorityError):
            client.embed_batch(["one"], prefix=profile.document_prefix,
                max_tokens=profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)


if __name__ == "__main__":
    unittest.main()


class UserManagedMlxTest(unittest.TestCase):
    def test_user_managed_client_uses_key_and_checks_response_without_admission(self):
        from unittest.mock import patch
        from ub_execute.context_bundle.local_engine_authority import MODEL_ID
        from ub_execute.context_bundle.rapid_mlx import UserManagedRapidMlxClient
        from ub_execute.context_bundle.retrieval import _require_mlx_ready

        class ManualHandler(Handler):
            authorization = None
            def do_POST(self):
                type(self).authorization = self.headers.get("Authorization")
                super().do_POST()

        server = ThreadingHTTPServer(("127.0.0.1", 0), ManualHandler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        original_connection = http.client.HTTPConnection
        class RedirectedConnection(original_connection):
            def __init__(self, host, port, **kwargs):
                self.assert_endpoint = (host, port)
                super().__init__(host, server.server_port, **kwargs)
            def connect(self):
                super().connect()
                actual = self.sock
                class SocketProxy:
                    def __getattr__(self, name): return getattr(actual, name)
                    def getpeername(self): return ("127.0.0.1", 18080)
                self.sock = SocketProxy()
        profile = RetrievalProfileV1("test", MODEL_ID, sha("weights"), sha("tokenizer"),
            sha("inference"), "l2_unit_v1", 3, "doc: ", "code: ", "query: ", sha("chunker"),
            max_batch=2, timeout_ms=1000)
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "key"
            key.write_text("synthetic-key\n")
            key.chmod(0o600)
            with patch("ub_execute.context_bundle.rapid_mlx.http.client.HTTPConnection", RedirectedConnection):
                client = UserManagedRapidMlxClient(profile, api_key_path=str(key), wire_model_id="default")
                self.assertEqual(((1.0, 0.0, 0.0),), client.embed_batch(["sample"],
                    prefix=profile.document_prefix, max_tokens=profile.max_query_tokens,
                    timeout_ms=1000, cancellation=lambda: False))
                self.assertEqual("Bearer synthetic-key", ManualHandler.authorization)
                keyless = UserManagedRapidMlxClient(profile, api_key_path=None, wire_model_id="default")
                keyless.embed_batch(["sample"], prefix=profile.document_prefix,
                    max_tokens=profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
                self.assertIsNone(ManualHandler.authorization)
                cancelled = threading.Event()
                ManualHandler.delay = 0.3
                timer = threading.Timer(0.05, cancelled.set)
                timer.start()
                try:
                    with self.assertRaises(TimeoutError):
                        client.embed_batch(["sample"], prefix=profile.document_prefix,
                            max_tokens=profile.max_query_tokens, timeout_ms=1000, cancellation=cancelled.is_set)
                finally:
                    timer.cancel()
                    ManualHandler.delay = 0
                with self.assertRaises((AuthorityError, AttributeError)):
                    _require_mlx_ready(client, profile)
                client.wire_model_id = "wrong"
                with self.assertRaises(AuthorityError):
                    client.embed_batch(["sample"], prefix=profile.document_prefix,
                        max_tokens=profile.max_query_tokens, timeout_ms=1000, cancellation=lambda: False)
            key.chmod(0o644)
            with self.assertRaises(AuthorityError):
                UserManagedRapidMlxClient(profile, api_key_path=str(key), wire_model_id="default")

    def test_mcp_advisory_query_uses_authorized_generation_and_lease(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.host_index import _FencedRetriever
        from ub_execute.context_bundle.identity import context_identity_sha256
        from ub_execute.context_bundle.retrieval import (HybridContextRetriever, RetrievalPermitV1,
            RetrievalRecordV1, RetrievalSnapshotV1)
        from ub_execute.tools import call

        profile = RetrievalProfileV1("test", "model", sha("weights"), sha("tokenizer"),
            sha("inference"), "l2_unit_v1", 3, "doc: ", "code: ", "query: ", sha("chunking"), timeout_ms=1000)
        namespace = RetrievalNamespaceV1("project", "bundle", "run", sha("baseline"))
        ref = RecordRef("record", 1, "source", 1, sha("record"))
        record = RetrievalRecordV1(namespace, "generation", profile.sha256, ref, "revision", "accepted",
            "frozen_plan", "record:1", sha("authorized text"), "authorized text")
        snapshot = RetrievalSnapshotV1(namespace, "generation", profile.sha256, profile.lexical_policy_id,
            "unavailable", (record,), (), (), 1, True)
        class Index:
            oversized = False
            def search_snapshot(self, request, modes, limit):
                if self.oversized:
                    return RetrievalSnapshotV1(namespace, "generation", profile.sha256,
                        profile.lexical_policy_id, "unavailable", (record,), (), (), 2, False)
                return snapshot
        class Authorizer:
            allowed = True
            modes = frozenset({"dense"})
            def authorize(self, request):
                if not self.allowed: raise AuthorityError("Denied.")
                return RetrievalPermitV1(namespace, "generation", self.modes, 1, time.monotonic() + 10)
        class Provider:
            profile_artifact_receipts = {}
            current = True
            released = False
            def issue_authority_receipt(self, target, **kwargs): return {"receipt_id": "operation"}
            def acquire_index_lease(self, receipt, target, operation_id, dependencies):
                clean = {key: value for key, value in target.items() if key != "operation_sha256"}
                return {"operation_kind": "retrieval_query_read", "operation_id": operation_id,
                    "receipt_id": "operation", "operation_sha256": target["operation_sha256"],
                    "dependency_receipts_sha256": target["dependency_receipts_sha256"],
                    "target_sha256": context_identity_sha256("authority_target", clean)}
            def check_operation_lease(self, lease): return self.current
            def release_operation_lease(self, lease, **kwargs): self.released = True
        class Client:
            sent = []
            expire = False
            def embed_batch(self, texts, **kwargs):
                self.sent.extend(texts)
                if self.expire:
                    provider.current = False
                    if kwargs["cancellation"]():
                        raise TimeoutError("The lease expired.")
                return tuple((1.0, 0.0, 0.0) for _ in texts)
        authorizer, provider, client = Authorizer(), Provider(), Client()
        fresh = {"value": True}
        index = Index()
        inner = HybridContextRetriever(profile=profile, authorizer=authorizer, index=index, embedder=None,
            admission=None, source_is_current=lambda item: fresh["value"])
        query = SimpleNamespace(receipt={"receipt_id": "query", "target": {}})
        fenced = _FencedRetriever(inner, query, SimpleNamespace(dependency_receipts=lambda: []), provider)
        runtime = Runtime.__new__(Runtime)
        runtime.context_retriever, runtime.context_user_managed_mlx = fenced, client
        runtime.recorder = None
        request = {"namespace": namespace.__dict__, "generation_id": "generation", "query": "find",
                   "query_kind": "document"}
        result = call(runtime, "context_retrieve_user_managed", {"request": request})
        self.assertEqual("unsandboxed_unqualified", result["qualification"])
        self.assertFalse(result["evidence_eligible"])
        self.assertEqual("authorized text", result["hits"][0]["text"])
        self.assertEqual(["authorized text", "find"], client.sent)
        self.assertTrue(provider.released)
        self.assertFalse(result["truncated"])
        self.assertEqual(sha("authorized text"), result["hits"][0]["returned_text_sha256"])
        self.assertNotIn("repository_complete", result)
        fenced.partition_sha256 = sha("partition")
        partitioned = call(runtime, "context_retrieve_user_managed", {"request": request})
        self.assertEqual(fenced.partition_sha256, partitioned["repository_partition_sha256"])
        self.assertFalse(partitioned["repository_complete"])
        client.expire = True
        with self.assertRaises(TimeoutError):
            call(runtime, "context_retrieve_user_managed", {"request": request})
        client.expire, provider.current = False, True
        fresh["value"] = False
        client.sent.clear()
        with self.assertRaises(AuthorityError):
            call(runtime, "context_retrieve_user_managed", {"request": request})
        self.assertEqual([], client.sent)
        fresh["value"], provider.current = True, False
        with self.assertRaises(AuthorityError):
            call(runtime, "context_retrieve_user_managed", {"request": request})
        self.assertEqual([], client.sent)
        provider.current, index.oversized = True, True
        with self.assertRaises(AuthorityError):
            call(runtime, "context_retrieve_user_managed", {"request": request})
        self.assertEqual([], client.sent)
        index.oversized, authorizer.modes = False, frozenset({"fts5"})
        with self.assertRaises(AuthorityError):
            call(runtime, "context_retrieve_user_managed", {"request": request})
        self.assertEqual([], client.sent)


class AdvisoryStorageTest(unittest.TestCase):
    def test_persistent_vectors_are_separate_and_reopen_for_bounded_candidates(self):
        from dataclasses import replace
        from ub_execute.context_bundle.advisory_index import AdvisorySQLiteIndex
        from ub_execute.context_bundle.retrieval import RetrievalRecordV1, RetrievalRequestV1
        profile = RetrievalProfileV1("test", "model", sha("weights"), sha("tokenizer"), sha("inference"),
            "l2_unit_v1", 3, "doc: ", "code: ", "query: ", sha("chunking"))
        namespace = RetrievalNamespaceV1("project", "bundle", "run", sha("baseline"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "advisory.sqlite"
            index = AdvisorySQLiteIndex(path)
            digest = sha("build")
            generation = index.begin_fenced(namespace, profile.sha256, None,
                                            operation_id="build", request_sha256=digest)
            index.bind(generation, "source-generation", "wire-model", digest)
            records = []
            for number in range(130):
                text = "source " + str(number)
                ref = RecordRef("record-" + str(number), 1, "source", 1, sha("record-" + str(number)))
                records.append(RetrievalRecordV1(namespace, generation, profile.sha256, ref, "revision", "accepted",
                    "frozen_plan", "record:1", sha(text), text, (), (1.0, 0.0, 0.0)))
            for start in range(0, len(records), 16):
                index.add_batch(generation, records[start:start + 16])
            index.publish(generation, expected_active_generation=None)
            reopened = AdvisorySQLiteIndex(path)
            reopened.build_receipt = {"operation_id": "build", "target": {"action": "retrieval_index_build",
                "scope": ["retrieval:index:" + digest], "index_request_sha256": digest}}
            request = RetrievalRequestV1(namespace, "source-generation", "source", "document")
            candidates = tuple(replace(record, generation_id="source-generation", vector=None)
                               for record in (records[1], records[-1]))
            self.assertEqual(((1.0, 0.0, 0.0),) * 2,
                reopened.vectors_for(request, profile, "wire-model", candidates))
            with self.assertRaises(AuthorityError):
                reopened.vectors_for(request, profile, "other-model", candidates)
            with closing(reopened._connect()) as db:
                self.assertEqual("unavailable", db.execute("SELECT semantic_state FROM retrieval_generations").fetchone()[0])

    def test_expired_lease_stops_before_later_build_batch(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.advisory_index import AdvisoryIndexBuilder, AdvisorySQLiteIndex
        from ub_execute.context_bundle.retrieval import RetrievalRecordV1
        profile = RetrievalProfileV1("test", "model", sha("weights"), sha("tokenizer"), sha("inference"),
            "l2_unit_v1", 3, "doc: ", "code: ", "query: ", sha("chunking"), max_batch=1)
        namespace = RetrievalNamespaceV1("project", "bundle", "run", sha("baseline"))
        items = tuple(IndexInputV1(namespace, RecordRef("r" + str(n), 1, "source", 1, sha("r" + str(n))),
            "rev", "accepted", "frozen_plan", "anchor", "text " + str(n)) for n in range(2))
        request = IndexBuildRequestV1(namespace, tuple(item.ref for item in items))
        class Lease:
            allowed = True
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def check(self, requested, selected_profile): return self.allowed
        lease = Lease()
        class Client:
            wire_model_id = "wire"
            calls = 0
            def embed_batch(self, texts, **kwargs):
                self.calls += 1
                lease.allowed = False
                return ((1.0, 0.0, 0.0),)
        client = Client()
        class Loader:
            source_budget = SimpleNamespace(max_sources=10)
            source_policy = SimpleNamespace(require_indexable=lambda item: True)
            def load_index_inputs(self, value): return items
        class Admission:
            def require_admitted(self, selected_profile, generation): pass
        with tempfile.TemporaryDirectory() as directory:
            source = SQLiteRetrievalIndex(Path(directory) / "source.sqlite")
            source_id = source.begin(namespace, profile.sha256, None)
            source.add_batch(source_id, [RetrievalRecordV1(namespace, source_id, profile.sha256, item.ref,
                item.source_revision, item.source_state, item.authority, item.source_anchor,
                sha(item.text), item.text, item.exact_keys) for item in items])
            source.publish(source_id, expected_active_generation=None)
            index = AdvisorySQLiteIndex(Path(directory) / "advisory.sqlite")
            class Authority:
                def __init__(self): self.index = index
                def validate_composition(self, *args): pass
                def authorize_index(self, *args): return lease
                def _request_digest(self, *args): return sha("build")
            builder = AdvisoryIndexBuilder(profile=profile, client=client, admission=Admission(), loader=Loader(),
                authority=Authority(), source_index=source, source_generation_id=source_id)
            with self.assertRaises(AuthorityError):
                builder.build(request)
            self.assertEqual(1, client.calls)
            with closing(index._connect()) as db:
                self.assertEqual(0, db.execute("SELECT COUNT(*) FROM retrieval_active_generation").fetchone()[0])
                self.assertEqual(0, db.execute("SELECT COUNT(*) FROM advisory_vectors").fetchone()[0])

    def test_advisory_query_reports_truncated_text_and_its_hash(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.host_index import _FencedRetriever
        from ub_execute.context_bundle.retrieval import (HybridContextRetriever, RetrievalRecordV1,
            RetrievalRequestV1, RetrievalSnapshotV1)
        profile = RetrievalProfileV1("test", "model", sha("weights"), sha("tokenizer"), sha("inference"),
            "l2_unit_v1", 3, "doc: ", "code: ", "query: ", sha("chunking"), max_result_chars=256)
        namespace = RetrievalNamespaceV1("project", "bundle", "run", sha("baseline"))
        ref = RecordRef("record", 1, "source", 1, sha("record"))
        original = "x" * 300
        record = RetrievalRecordV1(namespace, "generation", profile.sha256, ref, "revision", "accepted",
            "frozen_plan", "anchor", sha(original), original)
        snapshot = RetrievalSnapshotV1(namespace, "generation", profile.sha256, profile.lexical_policy_id,
            "unavailable", (record,), (), (), 1, True)
        permit = RetrievalPermitV1(namespace, "generation", frozenset({"dense"}), 1, time.monotonic() + 10)
        inner = HybridContextRetriever(profile=profile,
            authorizer=SimpleNamespace(authorize=lambda request: permit),
            index=SimpleNamespace(search_snapshot=lambda *args: snapshot), embedder=None, admission=None,
            source_is_current=lambda item: True)
        client = SimpleNamespace(embed_batch=lambda texts, **kwargs: tuple((1.0, 0.0, 0.0) for _ in texts))
        request = RetrievalRequestV1(namespace, "generation", "query", "document")
        result = _FencedRetriever(inner, None, None, None)._search_user_managed(request, client,
                                                                               lease_is_current=lambda: True)
        hit = result["hits"][0]
        self.assertTrue(result["truncated"])
        self.assertTrue(hit["text_truncated"])
        self.assertEqual(sha(original), hit["content_sha256"])
        self.assertEqual(sha(original[:256]), hit["returned_text_sha256"])
