"""Host-captured evidence for the disposable task dashboard walkthrough.

This adapter captures loopback HTTP and read-only SQLite observations. Browser
evidence requires a separately composed trusted host capture service.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Mapping, Protocol
from urllib.parse import urlsplit

from .acceptance import (
    WalkthroughEvidenceVerificationV1, WalkthroughObservationV1,
    WalkthroughProfileV1, validate_observation,
)
from .errors import ValidationError
from .identity import canonical_json, json_value, sha256_bytes


_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_ARTIFACT_BYTES = 1024 * 1024
_BUILD_KEYS = ("frontend_build_id", "backend_build_id", "fixture_build_id")


class DashboardBrowserHost(Protocol):
    """Trusted host that executes an approved step and verifies its capture.

    The host must bind its attestation to the supplied context and independently
    capture the browser URL, screenshot, DOM, actions, observations, and builds.
    It must reject caller-supplied claims and stale or revoked captures.
    """

    def capture_step(self, *, context: Mapping, timeout: float) -> Mapping: ...
    def verify_capture(self, *, evidence: Mapping, context: Mapping) -> bool: ...


class TaskDashboardObservationAdapter:
    """Capture real fixture HTTP and SQLite observations in a private artifact store.

    Construct this object in trusted host composition. The runtime can inject it
    as a ``WalkthroughEvidenceVerifier``. The run's caller receives observations,
    not authority to write or replace the adapter's artifact files.
    """

    adapter_id = "p5-task-dashboard-local-v1"

    def __init__(self, *, artifact_directory: str | Path, fixture_directory: str | Path,
                 database_path: str | Path, base_url: str, timeout: float = 3.0,
                 browser_host: DashboardBrowserHost | None = None):
        fixture_path = Path(fixture_directory)
        database_file = Path(database_path)
        artifact_path = Path(artifact_directory)
        if fixture_path.is_symlink() or database_file.is_symlink() or artifact_path.is_symlink():
            raise ValidationError("Walkthrough fixture and artifact paths cannot be symbolic links.")
        self.fixture_directory = fixture_path.resolve(strict=True)
        self.database_path = database_file.resolve(strict=True)
        self.artifact_directory = artifact_path.resolve()
        self.base = urlsplit(base_url)
        self.timeout = timeout
        self.browser_host = browser_host
        if (self.base.scheme != "http" or self.base.username is not None
                or self.base.password is not None or self.base.path not in {"", "/"}
                or self.base.query or self.base.fragment or not self.base.hostname
                or not self.base.port):
            raise ValidationError("The dashboard adapter needs an HTTP loopback URL with a fixed port.")
        try:
            loopback = ipaddress.ip_address(self.base.hostname).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise ValidationError("The dashboard adapter only permits a numeric loopback address.")
        try:
            self.database_path.relative_to(self.fixture_directory)
        except ValueError as exc:
            raise ValidationError("The dashboard database must stay inside the owned fixture directory.") from exc
        self._require_private_directory(self.fixture_directory)
        self.artifact_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._require_private_directory(self.artifact_directory)
        self._require_private_database()
        if type(timeout) not in {int, float} or timeout <= 0 or timeout > 10:
            raise ValidationError("The dashboard adapter timeout must be between 0 and 10 seconds.")

    @staticmethod
    def _require_private_directory(path: Path) -> None:
        details = path.stat()
        if (not stat.S_ISDIR(details.st_mode) or details.st_uid != os.geteuid()
                or stat.S_IMODE(details.st_mode) & 0o077):
            raise ValidationError("Walkthrough evidence directories must be owner-only and host-owned.")

    def _require_private_database(self) -> None:
        details = self.database_path.stat()
        if (not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid()
                or self.database_path.is_symlink()):
            raise ValidationError("The fixture database must be an owned regular file.")

    def capture_http(self, *, profile: WalkthroughProfileV1, start: Mapping,
                     step_id: str, method: str, path: str, payload: Mapping | None = None
                     ) -> WalkthroughObservationV1:
        scenario = self._validate_capture(profile, start, step_id, "http")
        method = method.upper() if isinstance(method, str) else ""
        if method not in {"GET", "POST", "PATCH"}:
            raise ValidationError("Dashboard capture only supports GET, POST, or PATCH requests.")
        if not _valid_api_path(path, method):
            raise ValidationError("Dashboard capture needs an exact local task API path.")
        if method == "GET" and payload is not None:
            raise ValidationError("Dashboard GET capture cannot include a request body.")
        if method != "GET" and not isinstance(payload, Mapping):
            raise ValidationError("Dashboard write capture needs its exact JSON request body.")
        role = scenario.role
        served_builds = self._read_build_info()
        if served_builds != dict(start["build_ids"]):
            raise ValidationError("The dashboard build IDs differ from the walkthrough start.")
        request_body = (b"" if payload is None else json.dumps(
            dict(payload), ensure_ascii=True, separators=(",", ":"), sort_keys=True,
        ).encode("utf-8"))
        status, headers, response_body = self._request(
            method, path, role=role, body=request_body if method != "GET" else None,
        )
        try:
            parsed_body = json.loads(response_body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError("The dashboard response was not valid JSON evidence.") from exc
        if not isinstance(parsed_body, Mapping):
            raise ValidationError("The dashboard response evidence must be a JSON object.")
        correlation_id = headers.get("x-correlation-id")
        if not isinstance(correlation_id, str) or not correlation_id.strip():
            raise ValidationError("The dashboard response has no host-observed correlation ID.")
        if parsed_body.get("correlation_id") != correlation_id:
            raise ValidationError("The dashboard body and response header correlation IDs differ.")
        actual = {**dict(parsed_body), "http_status": status}
        observed_at = _now()
        request_body_sha = sha256_bytes(request_body)
        response_body_sha = sha256_bytes(response_body)
        source_evidence = {
            "kind": "http", "method": method, "path": path,
            "role_header": role, "request_body_base64": base64.b64encode(request_body).decode("ascii"),
            "request_body_sha256": request_body_sha,
            "response_status": status,
            "response_headers": {key: headers[key] for key in ("content-type", "x-correlation-id", "cache-control")
                                 if key in headers},
            "response_body_base64": base64.b64encode(response_body).decode("ascii"),
            "response_body_sha256": response_body_sha, "response_body": dict(parsed_body),
            "served_build_ids": served_builds,
        }
        source_reference = f"http://{self.base.hostname}:{self.base.port}{path}"
        source_revision = sha256_bytes(canonical_json({
            "method": method, "path": path, "role": role,
            "request_body_sha256": request_body_sha,
            "response_status": status, "response_body_sha256": response_body_sha,
            "correlation_id": correlation_id, "build_ids": served_builds,
        }))
        return self._write_observation(
            profile, start, scenario, step_id, "http", actual, correlation_id,
            observed_at, source_reference, source_revision, source_evidence,
        )

    def capture_database(self, *, profile: WalkthroughProfileV1, start: Mapping,
                         step_id: str, task_id: int) -> WalkthroughObservationV1:
        scenario = self._validate_capture(profile, start, step_id, "database")
        if type(task_id) is not int or task_id < 1:
            raise ValidationError("Database observation needs a positive task ID.")
        before = _file_sha256(self.database_path)
        try:
            connection = sqlite3.connect(self.database_path.as_uri() + "?mode=ro", uri=True,
                                         timeout=self.timeout)
            try:
                connection.execute("PRAGMA query_only=ON")
                connection.row_factory = sqlite3.Row
                journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
                if journal_mode.lower() != "delete":
                    raise ValidationError("The dashboard fixture database must use DELETE journaling.")
                row = connection.execute(
                    "SELECT id,title,status,created_at,updated_at FROM tasks WHERE id=?", (task_id,),
                ).fetchone()
                if row is None:
                    raise ValidationError("The dashboard task is absent from the read-only database view.")
                row_value = dict(row)
            finally:
                connection.close()
        except sqlite3.Error as exc:
            raise ValidationError("The dashboard database could not be read without writes.") from exc
        after = _file_sha256(self.database_path)
        if before != after:
            raise ValidationError("The dashboard database changed during the read-only observation.")
        row_sha = sha256_bytes(canonical_json(row_value))
        source_revision = sha256_bytes(canonical_json({
            "database_sha256": after, "row_sha256": row_sha,
        }))
        evidence = {
            "kind": "database", "database_path": str(self.database_path),
            "database_sha256": after, "journal_mode": "delete",
            "task_id": task_id, "row": row_value, "row_sha256": row_sha,
        }
        return self._write_observation(
            profile, start, scenario, step_id, "database", row_value, None, _now(),
            str(self.database_path), source_revision, evidence,
        )

    def capture_browser(self, *, profile: WalkthroughProfileV1, start: Mapping,
                        step_id: str) -> WalkthroughObservationV1:
        """Ask the trusted browser host to execute its approved scenario step."""
        scenario = self._validate_capture(profile, start, step_id, "browser")
        context = self._context(profile, start, step_id, "browser")
        host = self._browser_host()
        if self._read_build_info() != dict(start["build_ids"]):
            raise ValidationError("The dashboard build IDs differ from the walkthrough start.")
        evidence = host.capture_step(context=context, timeout=self.timeout)
        reference, revision, actual = self._verify_browser_artifact(evidence, context)
        if self._read_build_info() != dict(start["build_ids"]):
            raise ValidationError("The dashboard build IDs changed during browser capture.")
        return self._write_observation(profile, start, scenario, step_id, "browser", actual,
            None, _now(), reference, revision, evidence)

    def _browser_host(self):
        host = self.browser_host
        if (host is None or not callable(getattr(host, "capture_step", None))
                or not callable(getattr(host, "verify_capture", None))):
            raise ValidationError("Browser evidence needs a trusted host capture verifier.")
        return host

    def _verify_browser_artifact(self, evidence, context):
        fields = {"version", "context", "url", "screenshot_base64", "dom", "actions", "responses", "actual",
                  "served_build_ids", "host_attestation"}
        if not isinstance(evidence, Mapping) or set(evidence) != fields or evidence.get("version") != 1:
            raise ValidationError("Browser evidence must use the exact host capture schema.")
        url = evidence.get("url")
        parsed = urlsplit(url) if isinstance(url, str) and len(url) <= 4096 else None
        if (parsed is None or parsed.scheme != self.base.scheme or parsed.hostname != self.base.hostname
                or parsed.port != self.base.port or parsed.username is not None or parsed.password is not None):
            raise ValidationError("Browser capture must use the exact fixture origin.")
        dom, actions, responses, actual = evidence.get("dom"), evidence.get("actions"), evidence.get("responses"), evidence.get("actual")
        if (evidence.get("context") != context or evidence.get("served_build_ids") != context["build_ids"]
                or not isinstance(dom, str) or not dom or len(dom.encode("utf-8")) > 128 * 1024
                or not isinstance(actions, list) or not 1 <= len(actions) <= 64
                or any(not isinstance(item, dict) or set(item) != {"kind", "target", "observed"}
                       or any(not isinstance(item[key], str) or not item[key].strip() or len(item[key]) > 4096
                              for key in item) for item in actions)
                or not isinstance(responses, list) or not 1 <= len(responses) <= 32
                or not isinstance(actual, Mapping) or not actual
                or not isinstance(evidence.get("host_attestation"), Mapping)):
            raise ValidationError("Browser capture has incomplete action, context, or build evidence.")
        for response in responses:
            if (not isinstance(response, dict) or set(response) != {"method", "url", "status", "correlation_id", "body_base64", "body_sha256"}
                    or response.get("method") not in {"GET", "POST", "PATCH"}
                    or type(response.get("status")) is not int or not 100 <= response["status"] <= 599
                    or not isinstance(response.get("correlation_id"), str) or not response["correlation_id"].strip()):
                raise ValidationError("Browser response evidence has invalid fields.")
            response_url = urlsplit(response.get("url", ""))
            if (response_url.scheme != self.base.scheme or response_url.hostname != self.base.hostname
                    or response_url.port != self.base.port or response_url.username is not None
                    or response_url.password is not None):
                raise ValidationError("Browser response evidence names another origin.")
            try:
                response_bytes = base64.b64decode(response["body_base64"], validate=True)
            except (ValueError, TypeError) as exc:
                raise ValidationError("Browser response evidence has invalid bytes.") from exc
            if len(response_bytes) > 128 * 1024 or sha256_bytes(response_bytes) != response["body_sha256"]:
                raise ValidationError("Browser response bytes do not match their digest.")
        try:
            screenshot = base64.b64decode(evidence["screenshot_base64"], validate=True)
        except (ValueError, TypeError) as exc:
            raise ValidationError("Browser screenshot evidence is invalid.") from exc
        if not screenshot.startswith(b"\x89PNG\r\n\x1a\n") or len(screenshot) > 512 * 1024:
            raise ValidationError("Browser screenshot must be a bounded PNG image.")
        host = self._browser_host()
        if host.verify_capture(evidence=evidence, context=context) is not True:
            raise ValidationError("The browser host did not verify this exact capture.")
        if self._read_build_info() != context["build_ids"]:
            raise ValidationError("The dashboard build IDs changed after browser capture.")
        revision = sha256_bytes(canonical_json(evidence))
        return url, revision, json_value(actual)

    def verify_observation(self, *, run_id: str, walkthrough_id: str,
                           profile: WalkthroughProfileV1, start: Mapping,
                           observation: WalkthroughObservationV1
                           ) -> WalkthroughEvidenceVerificationV1:
        if (run_id != start.get("run_id") or walkthrough_id != start.get("walkthrough_id")
                or not _is_sha(observation.artifact_sha256)):
            raise ValidationError("Walkthrough artifact request does not bind the exact run and start.")
        try:
            validate_observation(profile, start, observation)
        except ValidationError:
            raise
        artifact_path = self.artifact_directory / (observation.artifact_sha256 + ".json")
        try:
            details = artifact_path.lstat()
            if (not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid()
                    or stat.S_IMODE(details.st_mode) & 0o077
                    or details.st_size < 2 or details.st_size > _MAX_ARTIFACT_BYTES):
                raise ValidationError("Walkthrough artifact file is not an owner-only bounded regular file.")
            artifact_bytes = artifact_path.read_bytes()
        except FileNotFoundError as exc:
            raise ValidationError("The host-owned walkthrough artifact is missing.") from exc
        if sha256_bytes(artifact_bytes) != observation.artifact_sha256:
            raise ValidationError("The host-owned walkthrough artifact digest does not match.")
        try:
            artifact = json.loads(artifact_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError("The host-owned walkthrough artifact is not valid JSON.") from exc
        if canonical_json(artifact) != artifact_bytes:
            raise ValidationError("The host-owned walkthrough artifact is not in canonical form.")
        expected_context = self._context(profile, start, observation.step_id, observation.source_type)
        expected_keys = {
            "version", "adapter_id", "context", "observation", "source_reference",
            "source_revision", "source_evidence",
        }
        if (not isinstance(artifact, Mapping) or set(artifact) != expected_keys
                or artifact.get("version") != 1 or artifact.get("adapter_id") != self.adapter_id
                or artifact.get("context") != expected_context
                or artifact.get("observation") != _observation_claim(observation)
                or not isinstance(artifact.get("source_evidence"), Mapping)):
            raise ValidationError("Walkthrough artifact provenance does not bind the exact observation.")
        evidence = artifact["source_evidence"]
        if observation.source_type == "http":
            source_reference, source_revision, actual = self._verify_http_artifact(
                evidence, observation, expected_role=start["role"],
            )
        elif observation.source_type == "database":
            source_reference, source_revision, actual = self._verify_database_artifact(
                evidence, observation,
            )
        elif observation.source_type == "browser":
            source_reference, source_revision, actual = self._verify_browser_artifact(evidence, expected_context)
        else:
            raise ValidationError("This adapter does not provide browser or manual observation proof.")
        if (artifact["source_reference"] != source_reference
                or artifact["source_revision"] != source_revision
                or actual != dict(observation.actual)):
            raise ValidationError("Walkthrough source bytes do not match the recorded actual observation.")
        scenario = profile.scenario(start["scenario_id"])
        return WalkthroughEvidenceVerificationV1(
            adapter_id=self.adapter_id, run_id=run_id, walkthrough_id=walkthrough_id,
            profile_sha256=profile.profile_sha256,
            scenario_sha256=start["scenario_sha256"], source_type=observation.source_type,
            source_reference=source_reference, source_revision=source_revision,
            artifact_sha256=observation.artifact_sha256,
            observation_sha256=sha256_bytes(canonical_json(observation.to_mapping())),
            candidate_commit=start["candidate_commit"],
            source_fingerprint=start["source_fingerprint"], runtime_sha256=start["runtime_sha256"],
            environment_sha256=scenario.environment_sha256, fixture_id=scenario.fixture_id,
            role=scenario.role, build_ids=dict(start["build_ids"]),
        )

    def _validate_capture(self, profile, start, step_id, source_type):
        if not isinstance(profile, WalkthroughProfileV1) or not isinstance(start, Mapping):
            raise ValidationError("Dashboard capture needs a typed frozen profile and start record.")
        if start.get("profile_sha256") != profile.profile_sha256:
            raise ValidationError("Dashboard capture uses another frozen profile.")
        scenario = profile.scenario(start.get("scenario_id"))
        if (start.get("scenario_sha256") != sha256_bytes(canonical_json(_scenario_body(scenario)))
                or start.get("fixture_id") != scenario.fixture_id
                or start.get("role") != scenario.role
                or start.get("environment_sha256") != scenario.environment_sha256
                or start.get("build_ids") != _scenario_builds(scenario)):
            raise ValidationError("Dashboard capture start differs from the frozen scenario identity.")
        step = next((value for value in scenario.steps if value.step_id == step_id), None)
        if step is None or source_type not in step.required_sources:
            raise ValidationError("Dashboard capture source or step is not required by the frozen scenario.")
        if (not all(_is_sha(start.get(key)) for key in (
                "source_fingerprint", "runtime_sha256", "environment_sha256"))
                or not isinstance(start.get("build_ids"), Mapping)
                or any(not _is_sha(start["build_ids"].get(key)) for key in _BUILD_KEYS)):
            raise ValidationError("Dashboard capture start has incomplete source and build identities.")
        return scenario

    def _write_observation(self, profile, start, scenario, step_id, source_type,
                           actual, correlation_id, observed_at, source_reference,
                           source_revision, source_evidence):
        claim = {
            "step_id": step_id, "source_type": source_type, "actual": dict(actual),
            "correlation_id": correlation_id, "observed_at": observed_at,
            "frontend_build_id": start["build_ids"]["frontend_build_id"],
            "backend_build_id": start["build_ids"]["backend_build_id"],
            "fixture_build_id": start["build_ids"]["fixture_build_id"],
        }
        artifact = {
            "version": 1, "adapter_id": self.adapter_id,
            "context": self._context(profile, start, step_id, source_type),
            "observation": claim, "source_reference": source_reference,
            "source_revision": source_revision, "source_evidence": source_evidence,
        }
        artifact_bytes = canonical_json(artifact)
        if len(artifact_bytes) > _MAX_ARTIFACT_BYTES:
            raise ValidationError("Walkthrough artifact exceeds its size limit.")
        artifact_sha = sha256_bytes(artifact_bytes)
        artifact_path = self.artifact_directory / (artifact_sha + ".json")
        try:
            descriptor = os.open(artifact_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(artifact_bytes)
                stream.flush()
                os.fsync(stream.fileno())
        except FileExistsError:
            raise ValidationError("A walkthrough artifact with the same digest already exists.") from None
        return WalkthroughObservationV1(
            **claim, artifact_sha256=artifact_sha,
        )

    def _context(self, profile, start, step_id, source_type):
        return {
            "run_id": start["run_id"], "walkthrough_id": start["walkthrough_id"],
            "profile_sha256": profile.profile_sha256,
            "scenario_sha256": start["scenario_sha256"],
            "scenario_id": start["scenario_id"], "step_id": step_id,
            "source_type": source_type, "candidate_commit": start["candidate_commit"],
            "source_fingerprint": start["source_fingerprint"],
            "runtime_sha256": start["runtime_sha256"],
            "environment_sha256": start["environment_sha256"],
            "starting_state_sha256": start["starting_state_sha256"],
            "fixture_id": start["fixture_id"], "role": start["role"],
            "build_ids": dict(start["build_ids"]),
        }

    def _read_build_info(self):
        status, headers, body = self._request("GET", "/api/build-info", role=None, body=None)
        if status != 200:
            raise ValidationError("The dashboard did not report its current build identities.")
        try:
            value = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError("The dashboard build identity response is invalid.") from exc
        if (not isinstance(value, Mapping) or set(value) != {*_BUILD_KEYS, "correlation_id"}
                or value.get("correlation_id") != headers.get("x-correlation-id")
                or any(not _is_sha(value.get(key)) for key in _BUILD_KEYS)):
            raise ValidationError("The dashboard build identity response is incomplete.")
        return {key: value[key] for key in _BUILD_KEYS}

    def _request(self, method, path, *, role, body):
        connection = http.client.HTTPConnection(
            self.base.hostname, self.base.port, timeout=self.timeout,
        )
        headers = {"Accept": "application/json"}
        if role is not None:
            headers["X-Fixture-Role"] = role
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            raw_body = response.read(_MAX_ARTIFACT_BYTES + 1)
            if len(raw_body) > _MAX_ARTIFACT_BYTES:
                raise ValidationError("Dashboard response exceeds the artifact bound.")
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            return response.status, response_headers, raw_body
        except OSError as exc:
            raise ValidationError("The local dashboard fixture is unavailable.") from exc
        finally:
            connection.close()

    def _verify_http_artifact(self, evidence, observation, *, expected_role):
        expected_fields = {
            "kind", "method", "path", "role_header", "request_body_base64",
            "request_body_sha256", "response_status", "response_headers",
            "response_body_base64", "response_body_sha256", "response_body",
            "served_build_ids",
        }
        if set(evidence) != expected_fields or evidence.get("kind") != "http":
            raise ValidationError("Dashboard HTTP artifact uses an invalid closed schema.")
        if (evidence.get("role_header") is None
                or evidence.get("role_header") != expected_role
                or evidence.get("served_build_ids") != {
                    "frontend_build_id": observation.frontend_build_id,
                    "backend_build_id": observation.backend_build_id,
                    "fixture_build_id": observation.fixture_build_id,
                }):
            raise ValidationError("Dashboard HTTP artifact has a different role or served build.")
        method, path = evidence.get("method"), evidence.get("path")
        parsed_path = urlsplit(path) if isinstance(path, str) else None
        if (method not in {"GET", "POST", "PATCH"} or parsed_path is None
                or parsed_path.scheme or parsed_path.netloc or parsed_path.fragment
                or not _valid_api_path(path, method)
                or type(evidence.get("response_status")) is not int
                or not 100 <= evidence["response_status"] <= 599
                or not isinstance(evidence.get("response_headers"), Mapping)):
            raise ValidationError("Dashboard HTTP artifact has an invalid method, path, or status.")
        try:
            request_body = base64.b64decode(evidence["request_body_base64"], validate=True)
            response_body = base64.b64decode(evidence["response_body_base64"], validate=True)
            parsed = json.loads(response_body)
        except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError("Dashboard HTTP artifact bytes are invalid.") from exc
        if (sha256_bytes(request_body) != evidence["request_body_sha256"]
                or sha256_bytes(response_body) != evidence["response_body_sha256"]
                or parsed != evidence["response_body"]
                or not isinstance(parsed, Mapping)
                or evidence["response_headers"].get("x-correlation-id") != observation.correlation_id
                or parsed.get("correlation_id") != observation.correlation_id):
            raise ValidationError("Dashboard HTTP artifact bytes do not match the observed response.")
        source_reference = f"http://{self.base.hostname}:{self.base.port}{evidence['path']}"
        source_revision = sha256_bytes(canonical_json({
            "method": evidence["method"], "path": evidence["path"],
            "role": evidence["role_header"],
            "request_body_sha256": evidence["request_body_sha256"],
            "response_status": evidence["response_status"],
            "response_body_sha256": evidence["response_body_sha256"],
            "correlation_id": observation.correlation_id,
            "build_ids": evidence["served_build_ids"],
        }))
        actual = {**dict(parsed), "http_status": evidence["response_status"]}
        return source_reference, source_revision, actual

    def _verify_database_artifact(self, evidence, observation):
        fields = {"kind", "database_path", "database_sha256", "journal_mode",
                  "task_id", "row", "row_sha256"}
        if set(evidence) != fields or evidence.get("kind") != "database":
            raise ValidationError("Dashboard database artifact uses an invalid closed schema.")
        if evidence.get("database_path") != str(self.database_path) or evidence.get("journal_mode") != "delete":
            raise ValidationError("Dashboard database artifact names another fixture database.")
        self._require_private_database()
        before = _file_sha256(self.database_path)
        if before != evidence.get("database_sha256"):
            raise ValidationError("The dashboard database changed after the observed read.")
        try:
            connection = sqlite3.connect(self.database_path.as_uri() + "?mode=ro", uri=True,
                                         timeout=self.timeout)
            try:
                connection.execute("PRAGMA query_only=ON")
                connection.row_factory = sqlite3.Row
                row = connection.execute(
                    "SELECT id,title,status,created_at,updated_at FROM tasks WHERE id=?",
                    (evidence["task_id"],),
                ).fetchone()
                actual = dict(row) if row is not None else None
            finally:
                connection.close()
        except sqlite3.Error as exc:
            raise ValidationError("The dashboard database cannot verify the captured row.") from exc
        after = _file_sha256(self.database_path)
        if before != after or actual != evidence.get("row"):
            raise ValidationError("The dashboard database row changed after the observed read.")
        row_sha = sha256_bytes(canonical_json(actual))
        if row_sha != evidence.get("row_sha256"):
            raise ValidationError("The dashboard database row digest does not match its artifact.")
        source_revision = sha256_bytes(canonical_json({
            "database_sha256": after, "row_sha256": row_sha,
        }))
        return str(self.database_path), source_revision, actual


def _observation_claim(observation):
    return {
        "step_id": observation.step_id, "source_type": observation.source_type,
        "actual": json_value(observation.actual), "correlation_id": observation.correlation_id,
        "observed_at": observation.observed_at,
        "frontend_build_id": observation.frontend_build_id,
        "backend_build_id": observation.backend_build_id,
        "fixture_build_id": observation.fixture_build_id,
    }


def _scenario_body(scenario):
    return {
        "scenario_id": scenario.scenario_id, "criterion_ids": list(scenario.criterion_ids),
        "steps": [{"step_id": item.step_id, "required_sources": list(item.required_sources),
                   "expected": dict(item.expected)} for item in scenario.steps],
        "fixture_id": scenario.fixture_id, "role": scenario.role,
        "frontend_build_id": scenario.frontend_build_id,
        "backend_build_id": scenario.backend_build_id,
        "fixture_build_id": scenario.fixture_build_id,
        "environment_sha256": scenario.environment_sha256,
        "starting_state_sha256": scenario.starting_state_sha256,
    }


def _scenario_builds(scenario):
    return {"frontend_build_id": scenario.frontend_build_id,
            "backend_build_id": scenario.backend_build_id,
            "fixture_build_id": scenario.fixture_build_id}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while chunk := stream.read(128 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _is_sha(value):
    return isinstance(value, str) and _SHA_RE.fullmatch(value) is not None


def _valid_api_path(value, method):
    if not isinstance(value, str):
        return False
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or parsed.fragment or ".." in parsed.path.split("/"):
        return False
    if parsed.path == "/api/tasks":
        return method in {"GET", "POST"}
    if re.fullmatch(r"/api/tasks/[1-9][0-9]*", parsed.path):
        return method == "PATCH" and not parsed.query
    return False
