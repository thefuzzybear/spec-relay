"""Opt-in capture for a pinned, staged Python app in an isolated container."""
from __future__ import annotations

import base64
import json
from pathlib import Path, PurePosixPath
import re
import time
from urllib.parse import urlsplit

from .docker_dashboard_browser import DockerDashboardBrowserHost, IMAGE, SECCOMP_SHA256, _RUNNER
from .errors import ValidationError
from .identity import canonical_json, sha256_bytes
from .walkthrough_artifacts import TaskDashboardObservationAdapter, _now

# The pinned image supplies Python. The staged script and its arguments are data,
# not a shell command. The app must listen on the supplied loopback port.
_STAGED_RUNNER = _RUNNER.replace(
    'import fcntl, os, select, socket, subprocess, sys, time',
    'import fcntl, json, os, select, socket, subprocess, sys, time',
).replace(
    '["/usr/bin/python3","-I","/fixture/server.py","--host","127.0.0.1","--port",port,"--database","/output/tasks.sqlite"]',
    '["/usr/bin/python3","-I"] + json.loads(sys.argv[2]) + [port]',
)


class DockerStagedBrowserHost(DockerDashboardBrowserHost):
    """Capture configured DOM actions against one staged Python app.

    The app script receives the numeric port as its final argument and must bind
    127.0.0.1. The Docker daemon and the staged app are trusted components.
    Captures attest observed DOM and image; they do not verify app semantics.
    """

    def __init__(self, *, source_files, script, script_args, steps, output_directory, **options):
        if (not isinstance(source_files, (list, tuple)) or not 1 <= len(source_files) <= 128
                or any(not isinstance(name, str) for name in source_files)
                or len(set(source_files)) != len(source_files)):
            raise ValidationError("The staged app needs a bounded list of source files.")
        files = tuple(sorted(source_files))
        for name in files:
            if (not isinstance(name, str) or len(name) > 256 or not name.isascii()
                    or not re.fullmatch(r"[A-Za-z0-9_.\-/]+", name)
                    or any(part in {"", ".", ".."} for part in name.split("/"))
                    or PurePosixPath(name).is_absolute()):
                raise ValidationError("A staged app source path is invalid.")
        if script not in files or not script.endswith(".py"):
            raise ValidationError("The staged app script must be a pinned Python source file.")
        if (not isinstance(script_args, list) or len(script_args) > 16
                or any(not isinstance(arg, str) or len(arg) > 256 or "\x00" in arg for arg in script_args)):
            raise ValidationError("The staged app arguments are invalid.")
        if not isinstance(steps, dict) or not 1 <= len(steps) <= 32:
            raise ValidationError("The staged app needs bounded capture steps.")
        for step, spec in steps.items():
            if (not isinstance(step, str) or not step or len(step) > 128 or not isinstance(spec, dict)
                    or set(spec) != {"path", "actions", "observe"} or not isinstance(spec["path"], str)
                    or not spec["path"].startswith("/") or spec["path"].startswith("//")
                    or len(spec["path"]) > 1024 or not isinstance(spec["actions"], list)
                    or len(spec["actions"]) > 16 or not isinstance(spec["observe"], dict)
                    or set(spec["observe"]) != {"selector", "text"}):
                raise ValidationError("A staged app capture step is invalid.")
            for action in spec["actions"]:
                if (not isinstance(action, dict) or action.get("kind") not in {"click", "fill"}
                        or set(action) != ({"kind", "selector"} if action.get("kind") == "click" else {"kind", "selector", "value"})
                        or any(not isinstance(v, str) or len(v) > 1024 for v in action.values())):
                    raise ValidationError("A staged app action is invalid.")
            if any(not isinstance(v, str) or not v or len(v) > 1024 for v in spec["observe"].values()):
                raise ValidationError("A staged app observation is invalid.")
        self.steps = json.loads(json.dumps(steps))
        self.execution = {"script": script, "args": list(script_args), "base_url": options.get("base_url")}
        super().__init__(step_titles={key: key for key in steps}, _source_files=files,
                         _runner=_STAGED_RUNNER, _runner_args=(json.dumps(["/fixture/" + script, *script_args]),),
                         _needs_database=False, database_path=Path(output_directory) / "tasks.sqlite", **options)

    def capture_step(self, *, context, timeout):
        try:
            return self._capture_staged(context=context, timeout=timeout)
        except BaseException:
            self.close()
            raise

    def _capture_staged(self, *, context, timeout):
        with self._lock:
            if (not isinstance(context, dict) or context.get("step_id") not in self.steps
                    or not self._matches_build(context)
                    or type(timeout) not in {int, float} or not 0 < timeout <= 10):
                raise ValidationError("The staged app capture context is invalid.")
            self.start()
            spec = self.steps[context["step_id"]]
            origin = f"http://127.0.0.1:{self.base.port}"
            target = self._call("Target.createTarget", {"url": "about:blank"})["targetId"]
            session = self._call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
            for method in ("Page.enable", "Network.enable", "Runtime.enable"):
                self._call(method, session=session)
            self._call("Page.navigate", {"url": origin + spec["path"]}, session=session)
            deadline = time.monotonic() + min(float(timeout), self.timeout)
            self._wait(session, "document.readyState", lambda value: value == "complete", deadline)
            for action in spec["actions"]:
                selector = json.dumps(action["selector"], ensure_ascii=True)
                if action["kind"] == "click":
                    expression = f"(()=>{{const e=document.querySelector({selector});if(!e)return false;e.click();return true}})()"
                else:
                    value = json.dumps(action["value"], ensure_ascii=True)
                    expression = f"(()=>{{const e=document.querySelector({selector});if(!e)return false;e.value={value};e.dispatchEvent(new Event('input',{{bubbles:true}}));e.dispatchEvent(new Event('change',{{bubbles:true}}));return true}})()"
                if self._evaluate(session, expression) is not True:
                    raise ValidationError("The staged app action could not be performed.")
            selector = json.dumps(spec["observe"]["selector"], ensure_ascii=True)
            expression = f"document.querySelector({selector})?.textContent ?? null"
            observed = self._wait(session, expression, lambda value: value == spec["observe"]["text"], deadline)
            page_url = self._evaluate(session, "location.href")
            if not isinstance(page_url, str) or not page_url.startswith(origin + "/"):
                raise ValidationError("The browser left the staged app origin.")
            for event in self._events:
                if event.get("sessionId") != session or event.get("method") != "Network.requestWillBeSent": continue
                url = urlsplit(event.get("params", {}).get("request", {}).get("url", ""))
                if url.scheme != "http" or url.hostname != "127.0.0.1" or url.port != self.base.port or url.username or url.password:
                    raise ValidationError("The browser requested content outside the staged app origin.")
            body = {"version": 1, "context": context, "url": page_url, "actions": spec["actions"],
                    "observation": {"selector": spec["observe"]["selector"], "text": observed},
                    "dom": self._evaluate(session, "document.documentElement.outerHTML"),
                    "screenshot_base64": self._call("Page.captureScreenshot", {"format": "png"}, session=session)["data"]}
            self._require_process()
            digest = sha256_bytes(canonical_json(body))
            claim = {"version": 1, "instance_id": self.instance_id, "container_id": self.container_id,
                     "image_id": self.image_id, "image_digest": IMAGE, "docker_sha256": self.executable_sha256,
                     "seccomp_sha256": SECCOMP_SHA256, "build_sha256": self.fixture_sha256,
                     "steps_sha256": sha256_bytes(canonical_json(self.steps)),
                     "execution_sha256": sha256_bytes(canonical_json(self.execution)), "payload_sha256": digest}
            body["host_attestation"] = {**claim, "signature": base64.b64encode(self.signer.sign(canonical_json(claim))).decode("ascii")}
            self._issued[digest] = session
            return body

    def verify_capture(self, *, evidence, context):
        with self._lock:
            self._require_process()
            if not isinstance(evidence, dict) or not isinstance(evidence.get("host_attestation"), dict): return False
            proof = evidence["host_attestation"]
            fields = {"version", "instance_id", "container_id", "image_id", "image_digest", "docker_sha256", "seccomp_sha256", "build_sha256", "steps_sha256", "execution_sha256", "payload_sha256", "signature"}
            if set(proof) != fields: return False
            body = {k: v for k, v in evidence.items() if k != "host_attestation"}
            digest = sha256_bytes(canonical_json(body))
            if (body.get("context") != context or digest not in self._issued or proof["payload_sha256"] != digest
                    or proof["version"] != 1 or proof["instance_id"] != self.instance_id
                    or proof["container_id"] != self.container_id or proof["image_id"] != self.image_id
                    or proof["image_digest"] != IMAGE or proof["docker_sha256"] != self.executable_sha256
                    or proof["seccomp_sha256"] != SECCOMP_SHA256 or proof["build_sha256"] != self.fixture_sha256
                    or proof["steps_sha256"] != sha256_bytes(canonical_json(self.steps))
                    or proof["execution_sha256"] != sha256_bytes(canonical_json(self.execution))): return False
            try: signature = base64.b64decode(proof["signature"], validate=True)
            except (ValueError, TypeError): return False
            if not self.signer.verify(canonical_json({k: v for k, v in proof.items() if k != "signature"}), signature): return False
            spec = self.steps.get(context.get("step_id"))
            if spec is None or not self._matches_build(context): return False
            selector = json.dumps(spec["observe"]["selector"], ensure_ascii=True)
            current = self._evaluate(self._issued[digest], f"document.querySelector({selector})?.textContent ?? null")
            return current == spec["observe"]["text"] and body.get("url") == self._evaluate(self._issued[digest], "location.href")

    def _matches_build(self, context):
        if context.get("build_sha256") == self.fixture_sha256:
            return True
        builds = context.get("build_ids")
        return (isinstance(builds, dict) and set(builds) == {"frontend_build_id", "backend_build_id", "fixture_build_id"}
                and all(value == self.fixture_sha256 for value in builds.values()))


class StagedBrowserObservationAdapter(TaskDashboardObservationAdapter):
    """Provide browser observations only for an exact staged source manifest."""

    adapter_id = "p5-staged-browser-v1"

    def __init__(self, *, artifact_directory, fixture_directory, browser_host, timeout):
        self.fixture_directory = Path(fixture_directory).resolve(strict=True)
        self._require_private_directory(self.fixture_directory)
        self.artifact_directory = Path(artifact_directory).resolve()
        self.artifact_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._require_private_directory(self.artifact_directory)
        if type(timeout) not in {int, float} or not 0 < timeout <= 10:
            raise ValidationError("The browser observation timeout is invalid.")
        self.browser_host, self.timeout, self.base = browser_host, timeout, browser_host.base

    def capture_http(self, **kwargs):
        raise ValidationError("The staged browser adapter does not provide HTTP evidence.")

    def capture_database(self, **kwargs):
        raise ValidationError("The staged browser adapter does not provide database evidence.")

    def verify_observation(self, *, observation, **kwargs):
        if observation.source_type != "browser":
            raise ValidationError("The staged browser adapter verifies browser evidence only.")
        return super().verify_observation(observation=observation, **kwargs)

    def capture_browser(self, *, profile, start, step_id):
        scenario = self._validate_capture(profile, start, step_id, "browser")
        context = self._context(profile, start, step_id, "browser")
        evidence = self.browser_host.capture_step(context=context, timeout=self.timeout)
        reference, revision, actual = self._verify_browser_artifact(evidence, context)
        return self._write_observation(profile, start, scenario, step_id, "browser", actual,
                                       None, _now(), reference, revision, evidence)

    def _verify_browser_artifact(self, evidence, context):
        host = self._browser_host()
        if host.verify_capture(evidence=evidence, context=context) is not True:
            raise ValidationError("The staged browser host did not verify the capture.")
        try:
            screenshot = base64.b64decode(evidence["screenshot_base64"], validate=True)
            observation = evidence["observation"]
            if (not screenshot.startswith(b"\x89PNG\r\n\x1a\n") or len(screenshot) > 512 * 1024
                    or not isinstance(evidence["dom"], str) or len(evidence["dom"].encode()) > 128 * 1024
                    or not isinstance(observation, dict) or set(observation) != {"selector", "text"}
                    or not isinstance(observation["text"], str)):
                raise ValueError()
            return evidence["url"], sha256_bytes(canonical_json(evidence)), {"text": observation["text"]}
        except (KeyError, TypeError, ValueError) as exc:
            raise ValidationError("The staged browser capture is invalid.") from exc
