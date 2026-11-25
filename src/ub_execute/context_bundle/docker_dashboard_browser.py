"""Opt-in Docker fixture host. Docker and its daemon are trusted host components."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import uuid

from .dashboard_browser_host import IsolatedDashboardBrowserHost
from .errors import ValidationError
from .identity import canonical_json, sha256_bytes
from .walkthrough_artifacts import TaskDashboardObservationAdapter

IMAGE = "mcr.microsoft.com/playwright@sha256:56be08aca06bf736a928da2e3235a3b63ef71ee97313beb18c6019fea791aba4"
SECCOMP_SHA256 = "cc3e61cabda6bbc1e53e54d27ba4d55a9d3be829b6dd1a596f4a7b31b1cc7849"
FIXTURE_FILES = ("server.py", "schema.sql", "seed.json", "static/index.html", "static/app.js", "static/style.css")

# The container has no host socket. Its stdin and stdout carry only CDP.
_RUNNER = r'''
import fcntl, os, select, socket, subprocess, sys, time
port=sys.argv[1]
env={"PATH":"/usr/bin:/bin","HOME":"/tmp","LANG":"C"}
server=subprocess.Popen(["/usr/bin/python3","-I","/fixture/server.py","--host","127.0.0.1","--port",port,"--database","/output/tasks.sqlite"], stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
for _ in range(200):
    if server.poll() is not None: sys.exit(31)
    s=socket.socket(); s.settimeout(.1)
    try: s.connect(("127.0.0.1",int(port))); s.close(); break
    except OSError: s.close(); time.sleep(.05)
else: sys.exit(32)
r1,w1=os.pipe(); r2,w2=os.pipe()
a=fcntl.fcntl(r1,fcntl.F_DUPFD,10); b=fcntl.fcntl(w2,fcntl.F_DUPFD,10)
os.close(r1); os.close(w2)
broker="import os,sys;os.dup2(int(sys.argv[1]),3,inheritable=True);os.dup2(int(sys.argv[2]),4,inheritable=True);os.execv(sys.argv[3],sys.argv[3:])"
chrome="/ms-playwright/chromium-1255/chrome-linux-arm64/chrome"
args=["/usr/bin/python3","-c",broker,str(a),str(b),chrome,"--headless=new","--remote-debugging-pipe","--user-data-dir=/tmp/chrome-profile","--disable-gpu","--disable-background-networking","--disable-component-update","--disable-extensions","--disable-sync","--no-first-run","--no-default-browser-check","about:blank"]
child=subprocess.Popen(args,pass_fds=(a,b),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
os.close(a);os.close(b)
try:
    while child.poll() is None and server.poll() is None:
        ready,_,_=select.select([0,r2],[],[],1)
        for fd in ready:
            data=os.read(fd,65536)
            if not data: sys.exit(0)
            dest=w1 if fd==0 else 1
            while data:
                n=os.write(dest,data); data=data[n:]
finally:
    child.terminate();server.terminate()
'''

_HTTP = r'''
import base64,http.client,json,sys
r=json.loads(sys.stdin.buffer.read())
c=http.client.HTTPConnection("127.0.0.1",int(sys.argv[1]),timeout=5)
h={"X-Fixture-Role":r["role"]} if r["role"] else {}
b=base64.b64decode(r["body"]) if r["body"] is not None else None
if b is not None:h["Content-Type"]="application/json"
c.request(r["method"],r["path"],body=b,headers=h)
x=c.getresponse(); body=x.read(131073)
print(json.dumps({"status":x.status,"headers":dict(x.getheaders()),"body":base64.b64encode(body).decode()}))
'''


def _hash_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(131072), b""):
            digest.update(block)
    return digest.hexdigest()


def _database_hash(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as source:
            before = os.fstat(source.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                    or before.st_size > 64 * 1024 * 1024):
                raise ValidationError("The fixture database is not an owned bounded file.")
            digest = hashlib.sha256()
            for block in iter(lambda: source.read(131072), b""): digest.update(block)
            after = os.fstat(source.fileno())
            current = os.lstat(path)
            if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    or (current.st_dev, current.st_ino) != (after.st_dev, after.st_ino)):
                raise ValidationError("The fixture database changed during hashing.")
            return digest.hexdigest()
    except OSError as exc:
        raise ValidationError("The fixture database is unavailable.") from exc


def fixture_manifest(directory, names=FIXTURE_FILES):
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise ValidationError("The fixture source directory is invalid.")
    rows = []
    for name in names:
        path = directory / name
        if any(part.is_symlink() for part in (path, *path.parents) if part != directory.parent):
            raise ValidationError("The fixture source cannot contain symbolic links.")
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
            raise ValidationError("A fixture source file is invalid.")
        rows.append({"path": name, "sha256": _hash_file(path)})
    return sha256_bytes(canonical_json(rows))


class DockerDashboardBrowserHost(IsolatedDashboardBrowserHost):
    """Capture the pinned fixture in a dedicated Docker container."""

    def __init__(self, *, docker, docker_sha256, docker_host, seccomp, fixture_source,
                 fixture_sha256, fixture_directory, database_path, base_url, step_titles, signer, timeout=10.0, step_statuses=None,
                 _source_files=FIXTURE_FILES, _runner=_RUNNER, _runner_args=(), _needs_database=True):
        super().__init__(executable=docker, executable_sha256=docker_sha256,
                         fixture_directory=fixture_directory, base_url=base_url,
                         step_titles=step_titles, signer=signer, timeout=timeout)
        self.step_statuses = dict(step_statuses or {})
        if (not set(self.step_statuses) <= set(self.step_titles)
                or any(value not in {"in_progress", "done"} for value in self.step_statuses.values())):
            raise ValidationError("The fixture status steps are invalid.")
        self.docker_host = str(docker_host)
        if not self.docker_host.startswith("unix:///"):
            raise ValidationError("Docker needs an explicit local Unix socket.")
        self.seccomp = Path(seccomp).resolve(strict=True)
        if _hash_file(self.seccomp) != SECCOMP_SHA256:
            raise ValidationError("The Docker seccomp profile does not match its pin.")
        self.fixture_source = Path(fixture_source)
        self._source_files, self._runner, self._runner_args, self._needs_database = _source_files, _runner, _runner_args, _needs_database
        if fixture_manifest(self.fixture_source, self._source_files) != fixture_sha256:
            raise ValidationError("The fixture source does not match its pin.")
        self.fixture_sha256 = fixture_sha256
        output = Path(database_path)
        if (not output.is_absolute() or output.name != "tasks.sqlite"
                or output.parent.parent.resolve(strict=True) != self.fixture_directory):
            raise ValidationError("The container database needs a new dedicated directory.")
        output.parent.mkdir(mode=0o700)
        self.output_directory = output.parent.resolve(strict=True)
        self.database_path = self.output_directory / output.name
        self.staged = Path(tempfile.mkdtemp(prefix="docker-fixture-", dir=self.fixture_directory))
        for name in self._source_files:
            target = self.staged / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.fixture_source / name, target)
            target.chmod(0o444)
        if fixture_manifest(self.staged, self._source_files) != self.fixture_sha256:
            raise ValidationError("The staged fixture does not match its pin.")
        if any("," in str(path) for path in (self.staged, self.output_directory)):
            raise ValidationError("Docker fixture paths cannot contain commas.")
        self.container_name = "ub-dashboard-" + uuid.uuid4().hex
        self.container_id = None
        self.image_id = None
        self._launch_attempted = False
        self._container_proofs = {}

    def _docker(self, *args, input=None):
        result = subprocess.run([str(self.executable), "--host", self.docker_host, *args], input=input,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=self.timeout, check=False,
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.fixture_directory)})
        if result.returncode != 0 or len(result.stdout) > 1024 * 1024:
            raise ValidationError("The Docker fixture command failed.")
        return result.stdout

    def _check_docker(self):
        if self._executable_hash() != self.executable_sha256:
            raise ValidationError("The Docker executable changed.")

    def _inspect_owned(self):
        self._check_docker()
        reference = self.container_id or self.container_name
        result = subprocess.run([str(self.executable), "--host", self.docker_host, "inspect", reference],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=self.timeout, check=False,
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.fixture_directory), "LC_ALL": "C"})
        if result.returncode != 0:
            if self.container_id is None and (b"No such object" in result.stderr or b"No such container" in result.stderr):
                return None
            raise ValidationError("The fixture container state could not be checked.")
        try: info = json.loads(result.stdout)[0]
        except (ValueError, IndexError, TypeError) as exc:
            raise ValidationError("The fixture container state is invalid.") from exc
        if (info.get("Name") != "/" + self.container_name
                or (info.get("Config", {}).get("Labels") or {}).get("ub.spec-relay.instance") != self.instance_id
                or info.get("Image") != self.image_id
                or (self.container_id is not None and info.get("Id") != self.container_id)):
            raise ValidationError("The fixture container ownership does not match.")
        return info

    def _require_process(self):
        if self.process is None or self.process.poll() is not None or self.container_id is None:
            raise ValidationError("The isolated fixture container is not running.")
        if self._executable_hash() != self.executable_sha256 or _hash_file(self.seccomp) != SECCOMP_SHA256:
            raise ValidationError("The Docker executable or sandbox profile changed.")
        if fixture_manifest(self.staged, self._source_files) != self.fixture_sha256:
            raise ValidationError("The staged fixture changed.")
        info = json.loads(self._docker("inspect", self.container_id))[0]
        config = info.get("HostConfig", {})
        mounts = info.get("Mounts", [])
        expected = {(str(self.staged), "/fixture", False), (str(self.output_directory), "/output", True)}
        observed = {(item.get("Source"), item.get("Destination"), item.get("RW")) for item in mounts}
        security = config.get("SecurityOpt") or []
        profiles = [item[8:] for item in security if item.startswith("seccomp=")]
        try: profile_matches = len(profiles) == 1 and json.loads(profiles[0]) == json.loads(self.seccomp.read_bytes())
        except (ValueError, OSError): profile_matches = False
        if (info.get("Id") != self.container_id or info.get("Image") != self.image_id
                or not info.get("State", {}).get("Running") or config.get("NetworkMode") != "none"
                or info.get("Config", {}).get("User") != "pwuser"
                or (info.get("Config", {}).get("Labels") or {}).get("ub.spec-relay.instance") != self.instance_id
                or config.get("Privileged") is not False
                or config.get("ReadonlyRootfs") is not True or config.get("CapDrop") != ["ALL"]
                or config.get("CapAdd") != ["CAP_SYS_CHROOT"] or "no-new-privileges" not in security
                or not profile_matches
                or len(mounts) != 2 or observed != expected
                or config.get("PidsLimit") != 512 or config.get("Memory") != 2 * 1024**3
                or config.get("CpusetCpus") != "0-1"):
            raise ValidationError("The isolated fixture container changed.")

    def _start(self):
        with self._lock:
            if self.process is not None:
                self._require_process()
                return self
            if self._launch_attempted:
                raise ValidationError("A fixture host cannot restart its container.")
            self._check_docker()
            image = json.loads(self._docker("image", "inspect", IMAGE))[0]
            if image.get("Architecture") != "arm64":
                raise ValidationError("The fixture image must use ARM64.")
            self.image_id = image["Id"]
            args = ["create", "-i", "--name", self.container_name,
                "--label", "ub.spec-relay.instance=" + self.instance_id,
                "--platform", "linux/arm64", "--network", "none", "--user", "pwuser", "--cap-drop", "ALL",
                "--cap-add", "SYS_CHROOT", "--security-opt", "no-new-privileges", "--security-opt", "seccomp=" + str(self.seccomp),
                "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m", "--shm-size", "256m",
                "--memory", "2g", "--pids-limit", "512", "--cpuset-cpus", "0-1",
                "--mount", "type=bind,src=" + str(self.staged) + ",dst=/fixture,readonly",
                "--mount", "type=bind,src=" + str(self.output_directory) + ",dst=/output",
                "--entrypoint", "/usr/bin/python3", IMAGE, "-I", "-c", self._runner, str(self.base.port), *self._runner_args]
            self._check_docker()
            self._launch_attempted = True
            created = self._docker(*args).decode("ascii").strip()
            if len(created) != 64 or any(char not in "0123456789abcdef" for char in created):
                raise ValidationError("The fixture container ID is invalid.")
            self.container_id = created
            self._check_docker()
            self.process = subprocess.Popen([str(self.executable), "--host", self.docker_host,
                "start", "-a", "-i", self.container_id], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, start_new_session=True,
                env={"PATH": "/usr/bin:/bin", "HOME": str(self.fixture_directory)})
            self._input, self._output = os.dup(self.process.stdin.fileno()), os.dup(self.process.stdout.fileno())
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                try:
                    self._call("Browser.getVersion", timeout=max(.1, deadline - time.monotonic()))
                    self._require_process()
                    if self._needs_database and not self.database_path.is_file():
                        raise ValidationError("The fixture database was not created.")
                    return self
                except (ValidationError, KeyError, json.JSONDecodeError):
                    if self.process.poll() is not None: raise
                    time.sleep(.05)
            raise ValidationError("The isolated fixture container did not start.")

    def close(self):
        process = self.process
        error = None
        try:
            if self._launch_attempted:
                info = self._inspect_owned()
                if info is not None and info.get("State", {}).get("Running"):
                    self._docker("stop", "--time", "3", info["Id"])
                    stopped = self._inspect_owned()
                    if stopped is None or stopped.get("State", {}).get("Running") is not False:
                        raise ValidationError("The fixture container did not stop.")
        except (ValidationError, subprocess.SubprocessError, OSError) as exc:
            error = exc
        try:
            super().close()
        finally:
            if process is not None:
                for stream in (process.stdin, process.stdout):
                    if stream is not None: stream.close()
        if error is not None:
            raise ValidationError("The fixture container cleanup could not be verified.") from error

    def capture_step(self, *, context, timeout):
        evidence = super().capture_step(context=context, timeout=timeout)
        old_proof = evidence.pop("host_attestation")
        old_digest = sha256_bytes(canonical_json(evidence))
        session = self._issued[old_digest]
        status = self.step_statuses.get(context["step_id"])
        if status:
            response_body = json.loads(base64.b64decode(evidence["responses"][0]["body_base64"]))
            task_id = response_body.get("id")
            if type(task_id) is not int or task_id < 1:
                raise ValidationError("The browser task ID is invalid.")
            target = f"http://127.0.0.1:{self.base.port}/api/tasks/{task_id}"
            title = json.dumps(self.step_titles[context["step_id"]], ensure_ascii=True)
            action = ("(()=>{const r=[...document.querySelectorAll('#tasks li')].find(x=>x.querySelector('.task-title')?.textContent==="
                      + title + ");if(!r)return false;r.querySelector('select').value=" + json.dumps(status)
                      + ";r.querySelector('button').click();return true})()")
            if self._evaluate(session, action) is not True:
                raise ValidationError("The browser could not update the fixture task.")
            deadline = time.monotonic() + min(float(timeout), self.timeout)
            response = None
            while time.monotonic() < deadline and response is None:
                self._evaluate(session, "document.readyState")
                response = next((e["params"] for e in self._events if e.get("sessionId") == session
                    and e.get("method") == "Network.responseReceived"
                    and e.get("params", {}).get("response", {}).get("url") == target
                    and e["params"]["response"].get("status") == 200), None)
                if response is None: time.sleep(.05)
            if response is None: raise ValidationError("The browser did not observe the task update.")
            while time.monotonic() < deadline and not any(e.get("sessionId") == session
                    and e.get("method") == "Network.loadingFinished"
                    and e.get("params", {}).get("requestId") == response["requestId"] for e in self._events):
                self._evaluate(session, "document.readyState"); time.sleep(.05)
            result = self._call("Network.getResponseBody", {"requestId": response["requestId"]}, session=session)
            raw = base64.b64decode(result["body"], validate=True) if result.get("base64Encoded") else result["body"].encode()
            updated = json.loads(raw)
            headers = {str(k).lower(): v for k, v in response["response"].get("headers", {}).items()}
            correlation = headers.get("x-correlation-id")
            if (updated.get("id") != task_id or updated.get("status") != status
                    or not isinstance(correlation, str) or updated.get("correlation_id") != correlation):
                raise ValidationError("The browser task update did not match the response.")
            self._wait(session, "document.body.innerText", lambda value: isinstance(value, str)
                       and ("· " + status + " ·") in value, deadline)
            evidence["dom"] = self._evaluate(session, "document.documentElement.outerHTML")
            evidence["screenshot_base64"] = self._call("Page.captureScreenshot", {"format": "png"}, session=session)["data"]
            evidence["actions"].append({"kind": "update", "target": "#tasks", "observed": status})
            evidence["responses"].append({"method": "PATCH", "url": target, "status": 200,
                "correlation_id": correlation, "body_base64": base64.b64encode(raw).decode("ascii"),
                "body_sha256": sha256_bytes(raw)})
            evidence["actual"]["status"] = status
        from urllib.parse import urlsplit
        for event in self._events:
            if event.get("sessionId") != session or event.get("method") != "Network.requestWillBeSent": continue
            url = urlsplit(event.get("params", {}).get("request", {}).get("url", ""))
            if (url.scheme != "http" or url.hostname != "127.0.0.1" or url.port != self.base.port
                    or url.username is not None or url.password is not None):
                raise ValidationError("The browser requested content outside the fixture origin.")
        digest = sha256_bytes(canonical_json(evidence))
        self._issued[digest] = session
        self._require_process()
        claim = {"version": 2, "instance_id": self.instance_id, "container_id": self.container_id,
                 "image_id": self.image_id, "image_digest": IMAGE, "docker_sha256": self.executable_sha256,
                 "seccomp_sha256": SECCOMP_SHA256, "fixture_sha256": self.fixture_sha256,
                 "database_sha256": _database_hash(self.database_path), "payload_sha256": digest}
        signature = base64.b64encode(self.signer.sign(canonical_json(claim))).decode("ascii")
        evidence["host_attestation"] = {**claim, "signature": signature}
        self._container_proofs[digest] = old_proof
        return evidence

    def verify_capture(self, *, evidence, context):
        if not isinstance(evidence, dict): return False
        proof = evidence.get("host_attestation")
        fields = {"version", "instance_id", "container_id", "image_id", "image_digest", "docker_sha256",
                  "seccomp_sha256", "fixture_sha256", "database_sha256", "payload_sha256", "signature"}
        if not isinstance(proof, dict) or set(proof) != fields: return False
        self._require_process()
        body = {k: v for k, v in evidence.items() if k != "host_attestation"}
        digest = sha256_bytes(canonical_json(body))
        if (proof["version"] != 2 or proof["instance_id"] != self.instance_id
                or proof["container_id"] != self.container_id or proof["image_id"] != self.image_id
                or proof["image_digest"] != IMAGE or proof["docker_sha256"] != self.executable_sha256
                or proof["seccomp_sha256"] != SECCOMP_SHA256 or proof["fixture_sha256"] != self.fixture_sha256
                or proof["database_sha256"] != _database_hash(self.database_path)
                or proof["payload_sha256"] != digest or digest not in self._container_proofs): return False
        try: signature = base64.b64decode(proof["signature"], validate=True)
        except (ValueError, TypeError): return False
        claim = {k: v for k, v in proof.items() if k != "signature"}
        if not self.signer.verify(canonical_json(claim), signature): return False
        session = self._issued[digest]
        current = self._evaluate(session, "JSON.stringify({url:location.href,"
            "builds:[...document.querySelectorAll('#build-identities dd')].map(x=>x.textContent),"
            "rows:[...document.querySelectorAll('#tasks li')].map(x=>({title:x.querySelector('.task-title')?.textContent,"
            "meta:x.querySelector('.task-meta')?.textContent}))})")
        try: current = json.loads(current)
        except (ValueError, TypeError): return False
        expected = [context["build_ids"][key] for key in ("frontend_build_id", "backend_build_id", "fixture_build_id")]
        return (body.get("context") == context and current.get("url") == body.get("url")
                and current.get("builds") == expected and any(row.get("title") == body["actual"].get("title")
                and ("· " + body["actual"].get("status", "") + " ·") in row.get("meta", "")
                for row in current.get("rows", [])))

    def request(self, method, path, *, role, body):
        self._require_process()
        request = {"method": method, "path": path, "role": role,
                   "body": base64.b64encode(body).decode() if body is not None else None}
        raw = self._docker("exec", "-i", self.container_id, "/usr/bin/python3", "-I", "-c", _HTTP,
                           str(self.base.port), input=json.dumps(request).encode())
        try:
            result = json.loads(raw)
            response = base64.b64decode(result["body"], validate=True)
            if len(response) > 128 * 1024: raise ValueError()
            return result["status"], {k.lower(): v for k, v in result["headers"].items()}, response
        except (ValueError, KeyError, TypeError) as exc:
            raise ValidationError("The fixture HTTP response is invalid.") from exc


class DockerDashboardObservationAdapter(TaskDashboardObservationAdapter):
    """Read fixture HTTP through the Docker control channel."""

    def _request(self, method, path, *, role, body):
        return self.browser_host.request(method, path, role=role, body=body)
