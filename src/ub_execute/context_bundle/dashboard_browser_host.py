"""Isolated, private-pipe Chrome capture for the disposable task dashboard.

The host owns one headless browser and retains its private profile. It executes
only host-configured create-task steps. A host-supplied signing key attests the
captured bytes. No user browser profile or Keychain is used.
"""
from __future__ import annotations

import base64
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from urllib.parse import urlsplit

from .errors import ValidationError
from .identity import canonical_json, sha256_bytes
from .dashboard_browser_network import FixtureOnlyProxy

_MAX_CDP_BYTES = 2 * 1024 * 1024


class IsolatedDashboardBrowserHost:
    """Run a pinned Chrome through private pipes and attest fixture observations."""

    def __init__(self, *, executable, executable_sha256, fixture_directory, base_url,
                 step_titles, signer, timeout=10.0):
        if sys.platform != "darwin":
            raise ValidationError("The isolated dashboard browser currently requires macOS.")
        self.executable = Path(executable).resolve(strict=True)
        if (not isinstance(executable_sha256, str) or len(executable_sha256) != 64
                or self._executable_hash() != executable_sha256):
            raise ValidationError("The browser executable does not match its exact SHA-256 pin.")
        self.executable_sha256 = executable_sha256
        directory = Path(fixture_directory)
        if directory.is_symlink() or not directory.is_dir() or directory.stat().st_uid != os.geteuid() or directory.stat().st_mode & 0o077:
            raise ValidationError("The browser fixture directory must be owner-only.")
        self.fixture_directory = directory.resolve(strict=True)
        self.base = urlsplit(base_url)
        if (self.base.scheme != "http" or self.base.hostname != "127.0.0.1"
                or not self.base.port or self.base.path not in {"", "/"} or self.base.query or self.base.fragment
                or self.base.username is not None or self.base.password is not None):
            raise ValidationError("The browser host needs an exact numeric loopback fixture origin.")
        if (not isinstance(step_titles, dict) or not step_titles or len(step_titles) > 32
                or any(not isinstance(k, str) or not k.strip() or not isinstance(v, str)
                       or not v.strip() or len(v) > 200 for k, v in step_titles.items())):
            raise ValidationError("The browser host needs bounded approved step titles.")
        if (not callable(getattr(signer, "sign", None)) or not callable(getattr(signer, "verify", None))
                or type(timeout) not in {int, float} or not 0 < timeout <= 30):
            raise ValidationError("The browser host needs a signer and bounded timeout.")
        self.step_titles, self.signer, self.timeout = dict(step_titles), signer, float(timeout)
        self.instance_id = uuid.uuid4().hex
        self.profile_directory = None
        self.process = None
        self.network_proxy = None
        self._input = self._output = None
        self._buffer = bytearray()
        self._events = []
        self._sequence = 0
        self._issued = {}
        self._lock = threading.RLock()

    def _executable_hash(self):
        digest = hashlib.sha256()
        with self.executable.open("rb") as stream:
            while chunk := stream.read(128 * 1024):
                digest.update(chunk)
        return digest.hexdigest()

    def _require_process(self):
        if self.process is None or self.process.poll() is not None:
            raise ValidationError("The isolated browser process is not running.")
        proc = ctypes.CDLL("/usr/lib/libproc.dylib")
        buffer = ctypes.create_string_buffer(4096)
        length = proc.proc_pidpath(self.process.pid, buffer, len(buffer))
        if length <= 0 or Path(os.fsdecode(buffer.value)).resolve() != self.executable:
            raise ValidationError("The browser process does not match the pinned executable.")
        if self._executable_hash() != self.executable_sha256:
            raise ValidationError("The pinned browser executable changed.")

    def start(self):
        try:
            return self._start()
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup_error:
                raise cleanup_error from error
            raise

    def _start(self):
        with self._lock:
            if self.process is not None:
                self._require_process()
                return self
            if self._executable_hash() != self.executable_sha256:
                raise ValidationError("The pinned browser executable changed before launch.")
            self.network_proxy = FixtureOnlyProxy(self.base.hostname, self.base.port).start()
            self.profile_directory = Path(tempfile.mkdtemp(prefix="dashboard-browser-", dir=self.fixture_directory))
            os.chmod(self.profile_directory, 0o700)
            child_read, parent_write = os.pipe()
            parent_read, child_write = os.pipe()
            high_read = fcntl.fcntl(child_read, fcntl.F_DUPFD, 10)
            high_write = fcntl.fcntl(child_write, fcntl.F_DUPFD, 10)
            os.close(child_read)
            os.close(child_write)
            broker = ("import os,sys; r=int(sys.argv[1]); w=int(sys.argv[2]); "
                      "os.dup2(r,3,inheritable=True); os.dup2(w,4,inheritable=True); "
                      "os.execv(sys.argv[3],sys.argv[3:])")
            network_profile = ("(version 1)(allow default)(deny network-outbound)"
                               f"(allow network-outbound (remote ip \"localhost:{self.network_proxy.port}\"))"
                               f"(allow network-outbound (remote unix-socket (subpath {json.dumps(str(self.profile_directory))})))")
            args = ["/usr/bin/sandbox-exec", "-p", network_profile, str(self.executable),
                    "--headless=new", "--remote-debugging-pipe",
                    "--user-data-dir=" + str(self.profile_directory), "--use-mock-keychain",
                    "--disable-background-networking", "--disable-component-update", "--disable-extensions",
                    "--disable-sync", "--no-first-run", "--no-default-browser-check",
                    "--proxy-server=http://127.0.0.1:" + str(self.network_proxy.port),
                    "--proxy-bypass-list=<-loopback>", "about:blank"]
            try:
                log_path = self.profile_directory / "browser.stderr"
                log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    self.process = subprocess.Popen([sys.executable, "-c", broker, str(high_read), str(high_write), *args],
                        pass_fds=(high_read, high_write), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=log_fd, start_new_session=True,
                        env={"PATH": "/usr/bin:/bin", "HOME": str(self.fixture_directory),
                             "TMPDIR": str(self.profile_directory), "LANG": "C"})
                finally:
                    os.close(log_fd)
                self._input, self._output = parent_write, parent_read
            except BaseException:
                os.close(parent_write)
                os.close(parent_read)
                raise
            finally:
                os.close(high_read)
                os.close(high_write)
            self._call("Browser.getVersion", timeout=self.timeout)
            self._require_process()
            return self

    def close(self):
        with self._lock:
            process = self.process
            for descriptor in (self._input, self._output):
                if descriptor is not None:
                    try: os.close(descriptor)
                    except OSError: pass
            self._input = self._output = None
            try:
                if process is not None and process.poll() is None:
                    try: os.killpg(process.pid, signal.SIGTERM)
                    except ProcessLookupError: pass
                    except PermissionError:
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            raise
                    try: process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        if process.poll() is None:
                            try: process.kill()
                            except ProcessLookupError: pass
                        process.wait(timeout=3)
                if process is not None:
                    try:
                        os.killpg(process.pid, 0)
                    except ProcessLookupError:
                        pass
                    else:
                        raise ValidationError("The isolated browser process group is still active.")
                self.process = None
            finally:
                if self.network_proxy is not None:
                    self.network_proxy.close()
                    self.network_proxy = None

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, traceback):
        self.close()

    def _message(self, deadline):
        while b"\0" not in self._buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self.process is None or self.process.poll() is not None:
                raise ValidationError("The isolated browser did not respond before its deadline.")
            ready, _, _ = select.select([self._output], [], [], remaining)
            if not ready:
                raise ValidationError("The isolated browser did not respond before its deadline.")
            chunk = os.read(self._output, 65536)
            if not chunk:
                raise ValidationError("The isolated browser pipe closed.")
            self._buffer.extend(chunk)
            if len(self._buffer) > _MAX_CDP_BYTES:
                raise ValidationError("The isolated browser response exceeds its bound.")
        raw, _, rest = self._buffer.partition(b"\0")
        self._buffer = bytearray(rest)
        try: value = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError("The isolated browser returned invalid protocol data.") from exc
        if not isinstance(value, dict):
            raise ValidationError("The isolated browser returned invalid protocol data.")
        return value

    def _call(self, method, params=None, *, session=None, timeout=None):
        self._sequence += 1
        request = {"id": self._sequence, "method": method, "params": params or {}}
        if session is not None:
            request["sessionId"] = session
        os.write(self._input, json.dumps(request, separators=(",", ":")).encode() + b"\0")
        deadline = time.monotonic() + min(self.timeout, timeout or self.timeout)
        while True:
            response = self._message(deadline)
            if response.get("id") == self._sequence:
                if "error" in response or not isinstance(response.get("result"), dict):
                    raise ValidationError("The isolated browser rejected a capture command.")
                return response["result"]
            if "method" in response:
                self._events.append(response)
                if len(self._events) > 2048:
                    raise ValidationError("The isolated browser emitted too many events.")

    def _evaluate(self, session, expression):
        result = self._call("Runtime.evaluate", {"expression": expression, "returnByValue": True,
                                                "awaitPromise": True}, session=session)
        if "exceptionDetails" in result or "value" not in result.get("result", {}):
            raise ValidationError("The browser could not inspect the fixture page.")
        return result["result"]["value"]

    def _wait(self, session, expression, predicate, deadline):
        while time.monotonic() < deadline:
            result = self._evaluate(session, expression)
            if predicate(result):
                return result
            time.sleep(0.05)
        raise ValidationError("The browser step did not reach its expected visible state.")

    def capture_step(self, *, context, timeout):
        try:
            return self._capture_step(context=context, timeout=timeout)
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup_error:
                raise cleanup_error from error
            raise

    def _capture_step(self, *, context, timeout):
        with self._lock:
            if not isinstance(context, dict) or context.get("step_id") not in self.step_titles or context.get("role") != "editor":
                raise ValidationError("The browser host has no approved procedure for this step and role.")
            if type(timeout) not in {int, float} or not 0 < timeout <= 10:
                raise ValidationError("Browser capture needs a bounded timeout.")
            self.start()
            deadline = time.monotonic() + min(float(timeout), self.timeout)
            origin = f"http://{self.base.hostname}:{self.base.port}"
            target = self._call("Target.createTarget", {"url": "about:blank"})["targetId"]
            session = self._call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
            self._call("Page.enable", session=session)
            self._call("Network.enable", {"maxTotalBufferSize": 1024 * 1024}, session=session)
            self._call("Runtime.enable", session=session)
            self._call("Page.navigate", {"url": origin + "/"}, session=session)
            builds_expr = "JSON.stringify([...document.querySelectorAll('#build-identities dd')].map(x=>x.textContent))"
            expected_builds = [context["build_ids"][key] for key in ("frontend_build_id", "backend_build_id", "fixture_build_id")]
            self._wait(session, builds_expr, lambda value: value == json.dumps(expected_builds, separators=(",", ":")), deadline)
            title = self.step_titles[context["step_id"]]
            js_title = json.dumps(title, ensure_ascii=True)
            create = ("(()=>{const r=document.querySelector('#role'),d=document.querySelector('#draft'),f=document.querySelector('#create-form');"
                      "if(!r||!d||!f)return false;r.value='editor';r.dispatchEvent(new Event('change',{bubbles:true}));"
                      f"d.value={js_title};d.dispatchEvent(new Event('input',{{bubbles:true}}));f.requestSubmit();return true;}})()")
            if self._evaluate(session, create) is not True:
                raise ValidationError("The browser could not perform the approved fixture action.")
            response = None
            while time.monotonic() < deadline and response is None:
                self._evaluate(session, "document.readyState")
                for event in self._events:
                    if (event.get("sessionId") == session and event.get("method") == "Network.responseReceived"
                            and event.get("params", {}).get("response", {}).get("url") == origin + "/api/tasks"
                            and event["params"]["response"].get("status") == 201):
                        response = event["params"]
                        break
                if response is None: time.sleep(0.05)
            if response is None:
                raise ValidationError("The browser did not observe the expected task creation response.")
            while time.monotonic() < deadline and not any(
                    event.get("sessionId") == session and event.get("method") == "Network.loadingFinished"
                    and event.get("params", {}).get("requestId") == response["requestId"] for event in self._events):
                self._evaluate(session, "document.readyState")
                time.sleep(0.05)
            if not any(event.get("sessionId") == session and event.get("method") == "Network.loadingFinished"
                       and event.get("params", {}).get("requestId") == response["requestId"] for event in self._events):
                raise ValidationError("The browser response did not finish before its deadline.")
            network_body = self._call("Network.getResponseBody", {"requestId": response["requestId"]}, session=session)
            raw_body = (base64.b64decode(network_body["body"], validate=True) if network_body.get("base64Encoded")
                        else network_body["body"].encode("utf-8"))
            try: response_body = json.loads(raw_body)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValidationError("The browser response body is invalid.") from exc
            headers = {str(k).lower(): v for k, v in response["response"].get("headers", {}).items()}
            correlation = headers.get("x-correlation-id")
            if (not isinstance(correlation, str) or response_body.get("correlation_id") != correlation
                    or response_body.get("title") != title or response_body.get("status") != "open"):
                raise ValidationError("The browser response does not match the approved action.")
            filter_js = ("(()=>{const x=document.querySelector('#title-filter');" + f"x.value={js_title};" +
                         "document.querySelector('#apply-filter').click();return true;})()")
            self._evaluate(session, filter_js)
            observed = self._wait(session, "JSON.stringify([...document.querySelectorAll('#tasks li')].map(x=>({title:x.querySelector('.task-title')?.textContent,meta:x.querySelector('.task-meta')?.textContent})))",
                lambda value: isinstance(value, str) and any(row.get("title") == title and "· open ·" in row.get("meta", "") for row in json.loads(value)), deadline)
            rows = json.loads(observed)
            row = next(item for item in rows if item.get("title") == title and "· open ·" in item.get("meta", ""))
            page_url = self._evaluate(session, "location.href")
            if not isinstance(page_url, str) or not page_url.startswith(origin + "/"):
                raise ValidationError("The browser left the approved fixture origin.")
            dom = self._evaluate(session, "document.documentElement.outerHTML")
            screenshot = self._call("Page.captureScreenshot", {"format": "png"}, session=session).get("data")
            for event in self._events:
                if event.get("sessionId") != session or event.get("method") != "Network.requestWillBeSent":
                    continue
                request_url = urlsplit(event.get("params", {}).get("request", {}).get("url", ""))
                if (request_url.scheme != self.base.scheme or request_url.hostname != self.base.hostname
                        or request_url.port != self.base.port or request_url.username is not None
                        or request_url.password is not None):
                    raise ValidationError("The browser requested content outside the fixture origin.")
            self._require_process()
            body = {"version": 1, "context": context, "url": page_url, "screenshot_base64": screenshot,
                "dom": dom, "actions": [{"kind": "submit", "target": "#create-form", "observed": "HTTP 201"},
                    {"kind": "filter", "target": "#title-filter", "observed": row["meta"]}],
                "responses": [{"method": "POST", "url": origin + "/api/tasks", "status": 201,
                    "correlation_id": correlation, "body_base64": base64.b64encode(raw_body).decode("ascii"),
                    "body_sha256": sha256_bytes(raw_body)}], "actual": {"title": row["title"], "status": "open"},
                "served_build_ids": dict(context["build_ids"])}
            digest = sha256_bytes(canonical_json(body))
            claim = {"version": 1, "instance_id": self.instance_id, "browser_pid": self.process.pid,
                     "browser_sha256": self.executable_sha256, "payload_sha256": digest}
            signature = base64.b64encode(self.signer.sign(canonical_json(claim))).decode("ascii")
            body["host_attestation"] = {**claim, "signature": signature}
            self._issued[digest] = session
            return body

    def verify_capture(self, *, evidence, context):
        with self._lock:
            self._require_process()
            proof = evidence.get("host_attestation") if isinstance(evidence, dict) else None
            fields = {"version", "instance_id", "browser_pid", "browser_sha256", "payload_sha256", "signature"}
            if not isinstance(proof, dict) or set(proof) != fields:
                return False
            body = {key: value for key, value in evidence.items() if key != "host_attestation"}
            digest = sha256_bytes(canonical_json(body))
            if (body.get("context") != context or digest not in self._issued or proof["payload_sha256"] != digest
                    or proof["version"] != 1 or proof["instance_id"] != self.instance_id
                    or proof["browser_pid"] != self.process.pid or proof["browser_sha256"] != self.executable_sha256):
                return False
            try: signature = base64.b64decode(proof["signature"], validate=True)
            except (ValueError, TypeError): return False
            claim = {key: value for key, value in proof.items() if key != "signature"}
            if not self.signer.verify(canonical_json(claim), signature):
                return False
            current = self._evaluate(self._issued[digest], "JSON.stringify({url:location.href,"
                "builds:[...document.querySelectorAll('#build-identities dd')].map(x=>x.textContent),"
                "rows:[...document.querySelectorAll('#tasks li')].map(x=>({title:x.querySelector('.task-title')?.textContent,"
                "meta:x.querySelector('.task-meta')?.textContent}))})")
            try: current = json.loads(current)
            except (ValueError, TypeError): return False
            expected_builds = [context["build_ids"][key] for key in
                               ("frontend_build_id", "backend_build_id", "fixture_build_id")]
            return (isinstance(current, dict) and current.get("url") == body["url"]
                    and current.get("builds") == expected_builds
                    and any(row.get("title") == body["actual"].get("title")
                            and "· open ·" in row.get("meta", "") for row in current.get("rows", [])))
