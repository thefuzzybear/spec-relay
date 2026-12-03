"""Host-owned Codex stdio channel for pre-dispatch context insertion.

This channel does not issue delivery witnesses or admit a run. A production
host must separately establish recipient authority and process isolation.
"""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import selectors
import stat
import threading
import time
import uuid
from typing import Protocol

from .errors import AuthorityError, ValidationError
from .identity import _parse_json_strict_with_limit, canonical_json, json_value, sha256_bytes


_MAX_FRAME = 2 * 1024 * 1024


class IsolatedCodexLauncher(Protocol):
    """Trusted host boundary for a pinned process and private configuration.

    The launcher must establish the running image identity without an exec
    race, isolate agent access to the host channel and signing resources,
    disable Keychain, and own the entire process group. A matching string in
    an untrusted object is not evidence of these properties.
    """

    def launch(self, executable: Path, executable_sha256: str, cwd: Path): ...
    def close(self, process): ...


@dataclass(frozen=True)
class InjectedContextObservation:
    """A successful private-channel insertion, not a delivery witness."""

    thread_id: str
    item_sha256: str
    payload_sha256: str
    request_id: str


class CodexHostChannel:
    """Own one pinned app-server process and insert text without starting a turn."""

    def __init__(self, executable, executable_sha256, *, cwd, model, launcher=None, timeout_seconds=15):
        executable = Path(executable)
        if (not executable.is_absolute() or not isinstance(executable_sha256, str)
                or len(executable_sha256) != 64 or any(c not in "0123456789abcdef" for c in executable_sha256)
                or not isinstance(model, str) or not model.strip()
                or type(timeout_seconds) not in (int, float) or not 1 <= timeout_seconds <= 60):
            raise ValidationError("Codex host channel needs pinned executable, model, and timeout.")
        self.executable, self.executable_sha256 = executable, executable_sha256
        self.cwd, self.model, self.timeout_seconds = Path(cwd), model, timeout_seconds
        if not self.cwd.is_absolute() or not self.cwd.is_dir():
            raise ValidationError("Codex host channel needs an existing absolute workspace.")
        self._process = None
        self._launcher = launcher
        self._buffer = bytearray()
        self._lock = threading.Lock()
        self._thread_id = None

    def _check_executable(self):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.executable, flags)
            with os.fdopen(descriptor, "rb") as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode) or before.st_size > 512 * 1024 * 1024:
                    raise AuthorityError("Codex executable is not a bounded regular file.")
                digest = hashlib.sha256()
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
        except OSError as exc:
            raise AuthorityError("Codex executable is unavailable.") from exc
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or digest.hexdigest() != self.executable_sha256):
            raise AuthorityError("Codex executable does not match its pinned identity.")

    def start(self):
        """Use the composed host launcher to start a private stdio server."""
        with self._lock:
            if self._process is not None:
                raise AuthorityError("Codex host channel is already started.")
            if (not callable(getattr(self._launcher, "launch", None))
                    or not callable(getattr(self._launcher, "close", None))):
                raise AuthorityError("Codex host channel needs a host-owned launcher.")
            self._check_executable()
            self._process = self._launcher.launch(self.executable, self.executable_sha256, self.cwd)
            try:
                self._check_executable()
                self._rpc("initialize", {"clientInfo": {"name": "spec-relay-host", "title": None, "version": "1"},
                                         "capabilities": {"experimentalApi": True, "requestAttestation": False}})
                self._send({"method": "initialized", "params": {}})
                response = self._rpc("thread/start", {"model": self.model, "cwd": str(self.cwd),
                                                       "approvalPolicy": "on-request", "sandbox": "read-only",
                                                       "ephemeral": True})
                thread = response.get("thread") if isinstance(response, dict) else None
                thread_id = thread.get("id") if isinstance(thread, dict) else None
                if not isinstance(thread_id, str) or not thread_id.strip() or len(thread_id) > 256:
                    raise AuthorityError("Codex did not create an exact recipient thread.")
                self._thread_id = thread_id
                return thread_id
            except BaseException:
                self._close()
                raise

    def inject_context(self, identity, content):
        """Insert one exact context item into this thread without starting work."""
        with self._lock:
            return self._inject_context(identity, content)

    def inject_context_for_thread(self, thread_id, identity, content):
        """Insert only if the live channel still owns the admitted thread."""
        with self._lock:
            if not isinstance(thread_id, str) or not thread_id.strip() or thread_id != self._thread_id:
                raise AuthorityError("The Codex channel does not own the admitted recipient thread.")
            return self._inject_context(identity, content)

    def inject_source_for_thread(self, thread_id, identity, content):
        """Insert exact source bytes into the admitted live thread."""
        from .codex_source_payload import validate_source_payload
        with self._lock:
            if not isinstance(thread_id, str) or not thread_id.strip() or thread_id != self._thread_id:
                raise AuthorityError("The Codex channel does not own the admitted recipient thread.")
            if self._process is None or self._process.poll() is not None:
                raise AuthorityError("Codex host channel is not available.")
            identity, content = json_value(identity), json_value(content)
            digest = validate_source_payload(identity, content)
            return self._insert_item("spec-relay-injected-source-v1", identity, content, digest)

    def thread_is_current(self, thread_id):
        """Check whether this host channel still owns a live thread."""
        with self._lock:
            if (not isinstance(thread_id, str) or not thread_id.strip() or thread_id != self._thread_id
                    or self._process is None or self._process.poll() is not None):
                return False
            try:
                self._drain_notifications()
            except (AuthorityError, OSError):
                self._close()
                return False
            return self._process.poll() is None

    def _inject_context(self, identity, content):
        if self._process is None or self._process.poll() is not None or self._thread_id is None:
            raise AuthorityError("Codex host channel is not available.")
        identity = json_value(identity)
        if not isinstance(identity, dict) or not isinstance(content, dict):
            raise ValidationError("Context insertion needs an exact identity and page object.")
        content = json_value(content)
        payload_sha = sha256_bytes(canonical_json(content))
        if identity.get("page_sha256") != payload_sha:
            raise AuthorityError("Context page bytes differ from the supplied identity.")
        return self._insert_item("spec-relay-injected-page-v1", identity, content, payload_sha)

    def _insert_item(self, schema, identity, content, payload_sha):
        body = {"schema": schema, "identity": identity, "content": content}
        text = canonical_json(body).decode("utf-8")
        item = {"type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}
        try:
            request_id, response = self._rpc_with_id("thread/inject_items", {"threadId": self._thread_id, "items": [item]})
            if response != {}:
                raise AuthorityError("Codex returned an invalid context insertion result.")
        except BaseException:
            self._close()
            raise
        return InjectedContextObservation(self._thread_id, sha256_bytes(canonical_json(item)), payload_sha, request_id)

    def _send(self, message):
        data = canonical_json(message) + b"\n"
        if len(data) > _MAX_FRAME or self._process is None or self._process.poll() is not None:
            raise AuthorityError("Codex host request is unavailable or too large.")
        fd = self._process.stdin.fileno()
        os.set_blocking(fd, False)
        sent, deadline = 0, time.monotonic() + self.timeout_seconds
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_WRITE)
            while sent < len(data):
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise AuthorityError("Codex host request timed out.")
                try:
                    count = os.write(fd, data[sent:])
                except BlockingIOError:
                    continue
                except OSError as exc:
                    raise AuthorityError("Codex host request could not be sent.") from exc
                if count <= 0:
                    raise AuthorityError("Codex host request could not be sent.")
                sent += count

    def _rpc(self, method, params):
        return self._rpc_with_id(method, params)[1]

    def _rpc_with_id(self, method, params):
        request_id = uuid.uuid4().hex
        self._send({"id": request_id, "method": method, "params": params})
        deadline = time.monotonic() + self.timeout_seconds
        for _ in range(4096):
            message = self._read_message(deadline)
            if "id" in message and "method" in message:
                raise AuthorityError("Codex requested an unsupported host action.")
            if message.get("id") == request_id:
                if "error" in message or "result" not in message:
                    raise AuthorityError("Codex rejected the host request.")
                return request_id, message["result"]
            if "id" in message and "method" not in message:
                raise AuthorityError("Codex returned an unexpected response ID.")
            self._check_notification(message)
        raise AuthorityError("Codex sent too many events before the response.")

    def _check_notification(self, message):
        if message.get("method") in {"thread/closed", "thread/archived"}:
            params = message.get("params")
            if (not isinstance(params, dict) or not isinstance(params.get("threadId"), str)
                    or self._thread_id is None or params["threadId"] == self._thread_id):
                raise AuthorityError("The Codex recipient thread is no longer available.")

    def _drain_notifications(self):
        """Check buffered and available notifications before attesting liveness."""
        with selectors.DefaultSelector() as selector:
            selector.register(self._process.stdout, selectors.EVENT_READ)
            for _ in range(4096):
                if b"\n" not in self._buffer:
                    if not selector.select(0):
                        if self._buffer:
                            raise AuthorityError("The Codex channel has an incomplete notification.")
                        return
                    chunk = os.read(self._process.stdout.fileno(), min(65536, _MAX_FRAME + 1 - len(self._buffer)))
                    if not chunk:
                        raise AuthorityError("The Codex host channel closed.")
                    self._buffer.extend(chunk)
                    if len(self._buffer) > _MAX_FRAME:
                        raise AuthorityError("Codex host response exceeds its frame limit.")
                    continue
                message = self._read_message(time.monotonic() + self.timeout_seconds)
                if "id" in message or "method" not in message:
                    raise AuthorityError("Codex returned an unexpected pending message.")
                self._check_notification(message)
        raise AuthorityError("Codex sent too many pending notifications.")

    def _read_message(self, deadline):
        while b"\n" not in self._buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AuthorityError("Codex host response timed out.")
            with selectors.DefaultSelector() as selector:
                selector.register(self._process.stdout, selectors.EVENT_READ)
                if not selector.select(remaining):
                    raise AuthorityError("Codex host response timed out.")
            chunk = os.read(self._process.stdout.fileno(), min(65536, _MAX_FRAME + 1 - len(self._buffer)))
            if not chunk:
                raise AuthorityError("Codex host channel closed before its response.")
            self._buffer.extend(chunk)
            if len(self._buffer) > _MAX_FRAME:
                raise AuthorityError("Codex host response exceeds its frame limit.")
        line, _, tail = self._buffer.partition(b"\n")
        self._buffer = bytearray(tail)
        try:
            value = _parse_json_strict_with_limit(bytes(line), _MAX_FRAME)
        except (ValueError, UnicodeDecodeError, ValidationError) as exc:
            raise AuthorityError("Codex returned malformed JSON.") from exc
        if not isinstance(value, dict):
            raise AuthorityError("Codex returned a non-object response.")
        return value

    def close(self):
        with self._lock:
            self._close()

    def _close(self):
        process = self._process
        self._thread_id = None
        self._buffer.clear()
        if process is not None:
            self._launcher.close(process)
            self._process = None
