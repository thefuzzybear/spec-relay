"""Private native Rapid-MLX host bound to signed engine and profile leases."""
from __future__ import annotations

import base64
import ctypes
import http.client
import io
import json
import os
import hashlib
import stat
from pathlib import Path
import threading
import time

from .errors import AuthorityError, ValidationError
from .identity import json_value
from .local_engine_authority import EngineRunFence, EngineLaunchSpec, MODEL_ID, WEIGHTS_SHA256, TOKENIZER_SHA256
from .local_retrieval_authority import LocalProfileAdmission
from .rapid_mlx import RapidMlxHostAttestation
from .retrieval import MlxAdapterStatusV1, RetrievalProfileV1


def _host_public_key(provider):
    verifier = provider.verifier
    key = getattr(verifier, "public_key", None)
    if key is None and getattr(verifier, "public_key_path", None) is not None:
        key = Path(verifier.public_key_path).read_bytes()
    if not isinstance(key, bytes) or len(key) > 16384:
        raise AuthorityError("The host verifier has no bounded public key.")
    try:
        lines = key.strip().splitlines()
        if lines[0] != b"-----BEGIN PUBLIC KEY-----" or lines[-1] != b"-----END PUBLIC KEY-----":
            raise ValueError()
        der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
        if len(der) != 44 or der[:12] != bytes.fromhex("302a300506032b6570032100"):
            raise ValueError()
        return der[12:].hex()
    except (ValueError, IndexError) as exc:
        raise AuthorityError("The host public key is not Ed25519.") from exc


class _NativeAPI:
    def __init__(self, path, digest):
        path = Path(path)
        if not path.is_absolute() or not isinstance(digest, str) or len(digest) != 64:
            raise ValidationError("The native library needs an absolute path and SHA-256 pin.")
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode) or before.st_size > 128 * 1024 * 1024 or before.st_nlink != 1:
                    raise AuthorityError("The native library is not a bounded regular file.")
                def identity(info):
                    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                def digest_stream():
                    stream.seek(0)
                    value = hashlib.sha256()
                    for block in iter(lambda: stream.read(131072), b""): value.update(block)
                    return value.hexdigest()
                if identity(os.lstat(path)) != identity(before) or digest_stream() != digest:
                    raise AuthorityError("The native library does not match its signed pin.")
                self.library = ctypes.CDLL(str(path))
                if (identity(os.fstat(stream.fileno())) != identity(before)
                        or identity(os.lstat(path)) != identity(before) or digest_stream() != digest):
                    raise AuthorityError("The native library changed during loading.")
        except OSError as exc:
            raise AuthorityError("The pinned native library is unavailable.") from exc
        byte_pointer = ctypes.POINTER(ctypes.c_ubyte)
        definitions = {
            "sr_engine_create": ([byte_pointer, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint64)], ctypes.c_int),
            "sr_engine_start": ([ctypes.c_uint64], ctypes.c_int),
            "sr_engine_ready": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_int),
            "sr_engine_check": ([ctypes.c_uint64], ctypes.c_int),
            "sr_engine_renew": ([ctypes.c_uint64, byte_pointer, ctypes.c_size_t], ctypes.c_int),
            "sr_engine_exchange_open": ([ctypes.c_uint64, byte_pointer, ctypes.c_size_t, ctypes.c_uint64,
                                          ctypes.POINTER(ctypes.c_uint64)], ctypes.c_int),
            "sr_engine_exchange_read": ([ctypes.c_uint64, byte_pointer, ctypes.c_size_t,
                                          ctypes.POINTER(ctypes.c_size_t)], ctypes.c_int),
            "sr_engine_exchange_check": ([ctypes.c_uint64], ctypes.c_int),
            "sr_engine_exchange_close": ([ctypes.c_uint64], ctypes.c_int),
            "sr_engine_stop": ([ctypes.c_uint64], ctypes.c_int),
        }
        for name, (args, result) in definitions.items():
            function = getattr(self.library, name)
            function.argtypes, function.restype = args, result

    @staticmethod
    def _buffer(data):
        return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)

    def create(self, config):
        data = json.dumps(config, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()
        output = ctypes.c_uint64()
        if self.library.sr_engine_create(self._buffer(data), len(data), ctypes.byref(output)) != 0 or output.value == 0:
            raise AuthorityError("The native host rejected the signed engine configuration.")
        return output.value

    def renew(self, session, lease):
        data = json.dumps(json_value(lease), ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()
        if self.library.sr_engine_renew(session, self._buffer(data), len(data)) != 0:
            raise AuthorityError("The native host rejected the renewed engine lease.")

    def open(self, session, payload, timeout_ms):
        output = ctypes.c_uint64()
        if self.library.sr_engine_exchange_open(session, self._buffer(payload), len(payload), timeout_ms,
                                                 ctypes.byref(output)) != 0 or output.value == 0:
            raise AuthorityError("The native host rejected the embedding request.")
        return output.value

    def read(self, lease, capacity):
        output = (ctypes.c_ubyte * capacity)()
        count = ctypes.c_size_t()
        if self.library.sr_engine_exchange_read(lease, output, capacity, ctypes.byref(count)) != 0 or count.value > capacity:
            raise AuthorityError("The native engine connection ended during the response.")
        return bytes(output[:count.value])


class _NativeResponseReader(io.RawIOBase):
    def __init__(self, lease):
        super().__init__()
        self.lease = lease

    def readable(self): return True

    def readinto(self, output):
        if not output: return 0
        data = self.lease.read(min(len(output), 65536))
        output[:len(data)] = data
        return len(data)


class _ResponseStream:
    def __init__(self, lease): self.lease = lease
    def makefile(self, mode):
        if mode != "rb": raise AuthorityError("The native response stream is read-only.")
        return io.BufferedReader(_NativeResponseReader(self.lease))


class _NativeExchange:
    lease_guarantee = "through_response"

    def __init__(self, owner, deadline):
        self.owner, self.deadline = owner, deadline
        self._lock, self._aborted, self._lease = threading.Lock(), False, None

    def __enter__(self): return self

    def check(self, profile, host, port):
        if (profile != self.owner.profile or host != "127.0.0.1" or port != self.owner.spec.port
                or time.monotonic() >= self.deadline): return False
        with self._lock:
            if self._aborted: return False
            lease = self._lease
        if not self.owner.current(): return False
        return lease is None or self.owner.api.library.sr_engine_exchange_check(lease) == 0

    def exchange(self, payload, response_limit, deadline):
        remaining = int((min(self.deadline, deadline) - time.monotonic()) * 1000)
        if remaining < 1: raise TimeoutError("The embedding request deadline expired.")
        lease = self.owner.api.open(self.owner.session, payload, remaining)
        with self._lock:
            if self._aborted:
                self.owner.api.library.sr_engine_exchange_close(lease)
                raise TimeoutError("The embedding request was cancelled.")
            self._lease = lease
        response = http.client.HTTPResponse(_ResponseStream(self))
        try:
            response.begin()
            return response.status, response.read(response_limit + 1)
        finally:
            response.close()

    def read(self, capacity):
        with self._lock:
            if self._aborted or self._lease is None: raise AuthorityError("The native connection is closed.")
            lease = self._lease
        return self.owner.api.read(lease, capacity)

    def abort(self):
        with self._lock:
            self._aborted, lease, self._lease = True, self._lease, None
        if lease is not None and self.owner.api.library.sr_engine_exchange_close(lease) != 0:
            raise AuthorityError("The native connection did not close.")

    def __exit__(self, exc_type, exc, traceback):
        self.abort()
        return False


class NativeMlxHost:
    """Compose a native supervisor with exact signed host and profile receipts."""

    def __init__(self, *, provider, profile, profile_receipt, spec, qualification_receipt,
                 launch_receipt, run_receipt, generation, library_path, library_sha256):
        if (not isinstance(profile, RetrievalProfileV1) or not isinstance(spec, EngineLaunchSpec)
                or profile.model_id != MODEL_ID or profile.checkpoint_sha256 != WEIGHTS_SHA256
                or profile.tokenizer_sha256 != TOKENIZER_SHA256 or profile.dimension != 768
                or profile.max_query_tokens != 1600 or spec.max_batch > profile.max_batch
                or spec.native_library_sha256 != library_sha256 or spec.guard_executable_path is None):
            raise ValidationError("The engine and retrieval profile do not match the selected model.")
        self.provider, self.profile, self.spec = provider, profile, spec
        self.profile_admission = LocalProfileAdmission(provider, profile_receipt)
        self.fence = EngineRunFence(provider, spec, qualification_receipt, launch_receipt, run_receipt,
                                    generation=generation, profile=profile, profile_receipt=profile_receipt)
        self.public_key = _host_public_key(provider)
        self.api = _NativeAPI(library_path, library_sha256)
        self.session, self._thread = None, None
        self._stop, self._failed, self._lock = threading.Event(), threading.Event(), threading.RLock()

    def start(self):
        if self.session is not None: raise AuthorityError("The native engine is already started.")
        self.profile_admission.require_admitted(self.profile, str(self.fence.generation))
        self.fence.__enter__()
        try:
            config = {"socket": str(self.provider.socket_path), "public_key": self.public_key,
                "lease": json_value(self.fence.lease), "spec": dict(self.spec.__dict__),
                "spec_sha256": self.spec.sha256, "profile_sha256": self.profile.sha256,
                "library_sha256": self.spec.native_library_sha256,
                "generation": self.fence.generation,
                "engine_run_id": self.fence.run_receipt["target"]["engine_run_id"]}
            self.session = self.api.create(config)
            self._thread = threading.Thread(target=self._renew, name="native-mlx-lease", daemon=True)
            self._thread.start()
            if self.api.library.sr_engine_start(self.session) != 0:
                raise AuthorityError("The native engine could not start under its signed policy.")
            deadline = time.monotonic() + self.spec.startup_ms / 1000
            while time.monotonic() < deadline and not self._failed.is_set():
                remaining = max(1, min(2000, int((deadline - time.monotonic()) * 1000)))
                if self.api.library.sr_engine_ready(self.session, remaining) == 0:
                    return self
                if self._stop.wait(.05): break
            raise AuthorityError("The native engine did not pass authenticated readiness.")
        except BaseException:
            self.close()
            raise

    def _renew(self):
        while not self._stop.wait(10):
            try:
                with self._lock:
                    renewed = self.fence.renew()
                    self.api.renew(self.session, renewed)
            except Exception:
                self._failed.set()
                return

    def current(self):
        if self.session is None or self._failed.is_set() or self._stop.is_set(): return False
        try:
            with self._lock:
                if not self.fence.check(): return False
            self.profile_admission.require_admitted(self.profile, str(self.fence.generation))
            return self.api.library.sr_engine_check(self.session) == 0
        except Exception:
            return False

    def attest(self, profile):
        if profile != self.profile or not self.current():
            raise AuthorityError("The signed native engine is not ready.")
        return RapidMlxHostAttestation(MlxAdapterStatusV1("ready", profile.sha256, profile.model_id,
            profile.dimension, self.spec.max_batch), "127.0.0.1", self.spec.port,
            profile.max_query_tokens, "error", True, self.spec.model_directory)

    def open_connection(self, profile, host, port, deadline):
        if profile != self.profile or host != "127.0.0.1" or port != self.spec.port or not self.current():
            raise AuthorityError("The native engine does not match this request.")
        return _NativeExchange(self, deadline)

    def close(self):
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=10)
            if self._thread.is_alive(): raise AuthorityError("The native lease renewal did not stop.")
        if self.session is not None:
            if self.api.library.sr_engine_stop(self.session) != 0:
                raise AuthorityError("The native engine did not stop. Its host fence remains held.")
            self.session = None
        if self.fence.lease is not None:
            self.fence.__exit__(None, None, None)
