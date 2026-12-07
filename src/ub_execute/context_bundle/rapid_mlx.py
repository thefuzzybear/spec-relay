"""Bounded client for the pinned Rapid-MLX embeddings endpoint.

Host attestation supplies properties that the endpoint does not report. This
client does not start the server or qualify the model.
"""

from dataclasses import dataclass
import http.client
import json
import math
from pathlib import PurePath
import threading
import time
from typing import Callable, Protocol, Sequence

from .errors import AuthorityError, ValidationError, EmbeddingRequestError
from .retrieval import MlxAdapterStatusV1, RetrievalProfileV1, _unit_vector


@dataclass(frozen=True)
class RapidMlxHostAttestation:
    status: MlxAdapterStatusV1
    host: str
    port: int
    max_tokens: int
    overflow_policy: str
    single_worker: bool
    locked_model_directory: str | None = None


class RapidMlxHostAttestor(Protocol):
    """Check live worker identity, artifact pins, limits, and host admission.

    The Rapid-MLX HTTP API cannot attest these properties. The host must
    bind them to the loopback endpoint and recheck them for every call.
    The host binds any locked model directory to the signed engine spec.
    """

    def attest(self, profile: RetrievalProfileV1) -> RapidMlxHostAttestation: ...

    def open_connection(self, profile: RetrievalProfileV1, host: str, port: int, deadline: float):
        """Return a lease over a connected and process-pinned HTTP socket."""
        ...


class RapidMlxEmbeddingClient:
    """Use one bounded in-flight request to an attested local worker.

    Cancellation returns promptly. The client retains its slot until the
    in-flight HTTP request ends. The host must bound work across processes.
    """

    def __init__(self, profile: RetrievalProfileV1, *, host: str, port: int,
                 attestor: RapidMlxHostAttestor, locked_model_directory: str | None = None):
        if (not isinstance(profile, RetrievalProfileV1) or host != "127.0.0.1"
                or type(port) is not int or not 1 <= port <= 65535
                or not callable(getattr(attestor, "attest", None))
                or not callable(getattr(attestor, "open_connection", None))
                or (locked_model_directory is not None and (not isinstance(locked_model_directory, str)
                    or not PurePath(locked_model_directory).is_absolute()
                    or ".." in PurePath(locked_model_directory).parts
                    or str(PurePath(locked_model_directory)) != locked_model_directory))):
            raise ValidationError("Rapid-MLX needs a pinned profile and an attested IPv4 loopback endpoint.")
        self.profile, self.host, self.port, self.attestor = profile, host, port, attestor
        self.locked_model_directory = locked_model_directory
        self._slot = threading.BoundedSemaphore(1)

    def _attestation(self):
        proof = self.attestor.attest(self.profile)
        if (not isinstance(proof, RapidMlxHostAttestation) or proof.host != self.host
                or type(proof.port) is not int or proof.port != self.port
                or type(proof.max_tokens) is not int or proof.max_tokens != self.profile.max_query_tokens
                or proof.overflow_policy != "error" or proof.single_worker is not True
                or proof.locked_model_directory != self.locked_model_directory
                or not isinstance(proof.status, MlxAdapterStatusV1)
                or proof.status.semantic_state != "ready" or proof.status.profile_sha256 != self.profile.sha256
                or proof.status.model_id != self.profile.model_id or proof.status.dimension != self.profile.dimension
                or not 1 <= proof.status.max_batch <= self.profile.max_batch):
            raise AuthorityError("The host has not attested this exact Rapid-MLX profile and endpoint.")
        return proof

    def status(self):
        return self._attestation().status

    def embed_batch(self, texts: Sequence[str], *, prefix: str, max_tokens: int,
                    timeout_ms: int, cancellation: Callable[[], bool]):
        proof = self._attestation()
        if (not isinstance(texts, (tuple, list)) or not 1 <= len(texts) <= proof.status.max_batch
                or prefix not in {self.profile.document_prefix, self.profile.code_query_prefix,
                                  self.profile.document_query_prefix}
                or max_tokens != proof.max_tokens or type(timeout_ms) is not int
                or not 1 <= timeout_ms <= self.profile.timeout_ms or not callable(cancellation)):
            raise ValidationError("Embedding request differs from the attested profile limits.")
        max_chars = (self.profile.max_document_chars if prefix == self.profile.document_prefix
                     else self.profile.max_query_chars)
        if any(not isinstance(item, str) or not item or len(item) > max_chars for item in texts):
            raise ValidationError("Embedding text exceeds the profile bounds.")
        if cancellation():
            raise TimeoutError("Embedding request was cancelled.")
        if not self._slot.acquire(blocking=False):
            raise AuthorityError("The local embedding worker already has a pending request.")
        finished = threading.Event()
        result = {}
        payload = json.dumps({"model": "default" if self.locked_model_directory else self.profile.model_id, "input": [prefix + text for text in texts],
                              "encoding_format": "float", "dimensions": self.profile.dimension},
                             ensure_ascii=False, allow_nan=False).encode("utf-8")
        response_limit = min(16 * 1024 * 1024, 4096 + len(texts) * self.profile.dimension * 32)

        deadline = time.monotonic() + timeout_ms / 1000
        stopped = threading.Event()
        active = {}
        active_lock = threading.Lock()

        def abort_active():
            stopped.set()
            with active_lock:
                lease = active.get("lease")
            if lease is not None:
                try:
                    lease.abort()
                except Exception:
                    pass

        def send():
            try:
                lease = self.attestor.open_connection(self.profile, self.host, self.port, deadline)
                if (getattr(lease, "lease_guarantee", None) != "through_response"
                        or not callable(getattr(lease, "check", None))
                        or not callable(getattr(lease, "abort", None))
                        or not callable(getattr(lease, "__enter__", None))
                        or not callable(getattr(lease, "__exit__", None))):
                    raise AuthorityError("The host did not provide a pinned connection lease.")
                with lease as held:
                    if held is not lease:
                        raise AuthorityError("The pinned connection lease is invalid.")
                    with active_lock:
                        active["lease"] = lease
                    if (stopped.is_set() or time.monotonic() >= deadline):
                        lease.abort()
                        raise TimeoutError("Embedding request was cancelled before sending.")
                    if lease.check(self.profile, self.host, self.port) is not True:
                        raise AuthorityError("The host did not pin the exact connected worker.")
                    exchange = getattr(lease, "exchange", None)
                    if callable(exchange):
                        status, raw = exchange(payload, response_limit, deadline)
                    else:
                        connection = getattr(lease, "connection", None)
                        if (not isinstance(connection, http.client.HTTPConnection) or connection.sock is None
                                or connection.sock.getpeername()[:2] != (self.host, self.port)):
                            raise AuthorityError("The host did not pin the exact connected worker.")
                        connection.request("POST", "/v1/embeddings", body=payload,
                                           headers={"Content-Type": "application/json", "Accept": "application/json"})
                        response = connection.getresponse()
                        status, raw = response.status, response.read(response_limit + 1)
                    if (stopped.is_set() or time.monotonic() >= deadline
                            or lease.check(self.profile, self.host, self.port) is not True):
                        raise AuthorityError("The pinned worker lease ended during the request.")
                    if type(status) is not int or not isinstance(raw, bytes) or status != 200 or len(raw) > response_limit:
                        raise AuthorityError("The local embedding endpoint rejected the request or exceeded its response limit.")
                    result["value"] = self._parse_response(raw, len(texts), self.locked_model_directory or self.profile.model_id)
            except Exception as exc:
                result["error"] = exc
            finally:
                with active_lock:
                    active.pop("lease", None)
                self._slot.release()
                finished.set()

        threading.Thread(target=send, name="rapid-mlx-embedding", daemon=True).start()
        while not finished.wait(min(0.02, max(0, deadline - time.monotonic()))):
            if cancellation():
                abort_active()
                raise TimeoutError("Embedding request was cancelled.")
            if time.monotonic() >= deadline:
                abort_active()
                raise TimeoutError("Embedding request exceeded its time limit.")
        if cancellation() or time.monotonic() >= deadline:
            abort_active()
            raise TimeoutError("Embedding request was cancelled or exceeded its time limit.")
        if "error" in result:
            raise AuthorityError("The local embedding request failed.") from result["error"]
        # A revoked attestation cannot authorize vectors received during the request.
        self._attestation()
        return result["value"]

    def _parse_response(self, raw, count, wire_model_id):
        def reject_constant(value):
            raise ValueError("Non-finite JSON number.")
        try:
            response = json.loads(raw, parse_constant=reject_constant)
            data = response["data"]
            if (not isinstance(response, dict) or response.get("object") != "list"
                    or response.get("model") != wire_model_id
                    or not isinstance(data, list) or len(data) != count):
                raise ValueError("Embedding response identity differs.")
            vectors = [None] * count
            for item in data:
                if not isinstance(item, dict) or item.get("object") != "embedding":
                    raise ValueError("Embedding response item is invalid.")
                index, vector = item.get("index"), item.get("embedding")
                if (type(index) is not int or not 0 <= index < count or vectors[index] is not None
                        or not isinstance(vector, list)
                        or any(type(value) not in {int, float} or not math.isfinite(value) for value in vector)):
                    raise ValueError("Embedding response index or vector is invalid.")
                vectors[index] = _unit_vector(vector, self.profile.dimension)
            return tuple(vectors)
        except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
            raise ValidationError("The local embedding response is invalid.") from exc


class UserManagedRapidMlxClient:
    """Connect to an unsandboxed, unqualified server under user control.

    This client cannot attest the server process or model artifacts. It does not
    implement the retrieval adapter status interface and cannot satisfy admission.
    """

    def __init__(self, profile: RetrievalProfileV1, *, api_key_path: str | None, wire_model_id: str):
        from .host_config import _read_file
        from .local_engine_authority import MODEL_ID
        if (not isinstance(profile, RetrievalProfileV1) or profile.model_id != MODEL_ID
                or not isinstance(wire_model_id, str) or not wire_model_id
                or len(wire_model_id) > 4096 or any(ord(c) < 32 for c in wire_model_id)):
            raise ValidationError("The user-managed server needs the exact model and wire model ID.")
        key = None
        if api_key_path is not None:
            key = _read_file(api_key_path, maximum=4096, private=True)
            try:
                key = key.decode("ascii").strip()
            except UnicodeDecodeError as exc:
                raise ValidationError("The API key file must contain an ASCII key.") from exc
            if not key or any(ord(c) < 33 or ord(c) > 126 for c in key):
                raise ValidationError("The API key file must contain one nonempty key.")
        self.profile, self.wire_model_id, self._api_key = profile, wire_model_id, key
        self._slot = threading.BoundedSemaphore(1)

    def embed_batch(self, texts: Sequence[str], *, prefix: str, max_tokens: int,
                    timeout_ms: int, cancellation: Callable[[], bool]):
        profile = self.profile
        if (not isinstance(texts, (tuple, list)) or not 1 <= len(texts) <= profile.max_batch
                or prefix not in {profile.document_prefix, profile.code_query_prefix, profile.document_query_prefix}
                or max_tokens != profile.max_query_tokens or type(timeout_ms) is not int
                or not 1 <= timeout_ms <= profile.timeout_ms or not callable(cancellation)):
            raise ValidationError("The embedding request differs from the profile limits.")
        limit = profile.max_document_chars if prefix == profile.document_prefix else profile.max_query_chars
        if any(not isinstance(item, str) or not item or len(item) > limit for item in texts):
            raise ValidationError("Embedding text exceeds the profile bounds.")
        if cancellation():
            raise TimeoutError("The embedding request was cancelled.")
        if not self._slot.acquire(blocking=False):
            raise AuthorityError("The user-managed client already has a pending request.")
        payload = json.dumps({"model": "default", "input": [prefix + text for text in texts],
                              "encoding_format": "float", "dimensions": profile.dimension},
                             ensure_ascii=False, allow_nan=False).encode("utf-8")
        response_limit = min(16 * 1024 * 1024, 4096 + len(texts) * profile.dimension * 32)
        deadline = time.monotonic() + timeout_ms / 1000
        finished, stopped = threading.Event(), threading.Event()
        lock, active, result = threading.Lock(), {}, {}

        def abort():
            stopped.set()
            with lock:
                connection = active.get("connection")
                if connection is not None and connection.sock is not None:
                    try:
                        connection.sock.shutdown(2)
                    except OSError:
                        pass
                    connection.close()

        def send():
            connection = http.client.HTTPConnection("127.0.0.1", 18080, timeout=timeout_ms / 1000)
            try:
                with lock:
                    active["connection"] = connection
                    if stopped.is_set():
                        return
                connection.connect()
                if stopped.is_set() or cancellation() or connection.sock.getpeername()[:2] != ("127.0.0.1", 18080):
                    raise AuthorityError("The server connection does not match the configured endpoint.")
                headers = {"Content-Type": "application/json", "Accept": "application/json"}
                if self._api_key is not None:
                    headers["Authorization"] = "Bearer " + self._api_key
                connection.request("POST", "/v1/embeddings", body=payload, headers=headers)
                response = connection.getresponse()
                raw = response.read(response_limit + 1)
                if response.status != 200:
                    category = ("auth_rejected" if response.status in {401, 403} else
                        "rate_limited" if response.status == 429 else
                        "server_unavailable" if 500 <= response.status <= 599 else "http_rejected")
                    raise EmbeddingRequestError(category)
                if len(raw) > response_limit:
                    raise EmbeddingRequestError("response_limit")
                result["value"] = RapidMlxEmbeddingClient._parse_response(self, raw, len(texts), self.wire_model_id)
            except Exception as exc:
                category = (exc.failure_category if isinstance(exc, EmbeddingRequestError) else
                    "permission_denied" if isinstance(exc, PermissionError) else
                    "connection_refused" if isinstance(exc, ConnectionRefusedError) else
                    "timeout" if isinstance(exc, TimeoutError) else
                    "invalid_response" if isinstance(exc, ValidationError) else
                    "connection_failed" if isinstance(exc, (OSError, http.client.HTTPException)) else "request_failed")
                result["error"] = category
            finally:
                connection.close()
                with lock:
                    active.pop("connection", None)
                self._slot.release()
                finished.set()

        threading.Thread(target=send, name="user-managed-rapid-mlx", daemon=True).start()
        while not finished.wait(min(0.02, max(0, deadline - time.monotonic()))):
            if cancellation() or time.monotonic() >= deadline:
                abort()
                raise TimeoutError("The embedding request was cancelled or exceeded its time limit.")
        if cancellation() or time.monotonic() >= deadline:
            abort()
            raise TimeoutError("The embedding request was cancelled or exceeded its time limit.")
        if "error" in result or "value" not in result:
            raise EmbeddingRequestError(result.get("error", "request_failed")) from None
        return result["value"]
