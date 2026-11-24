"""Criterion-linked running-app evidence and completion gates."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Protocol, Sequence
import hashlib
import re

from .errors import ValidationError
from .identity import canonical_json, freeze_json, json_value, sha256_bytes


_SOURCE_TYPES = {"browser", "http", "database", "host_receipt", "manual"}
_TERMINAL = {"passed", "failed", "blocked", "stale"}


class WalkthroughEvidenceVerifier(Protocol):
    """Trusted host boundary for artifact-backed app observations.

    Implementations must resolve the observation artifact from host-owned storage,
    verify its digest and source identity, and attest the served build and current
    run identity. Caller fields alone are never sufficient. The runtime must only
    receive an implementation from trusted server composition.
    """

    def verify_observation(self, *, run_id: str, walkthrough_id: str,
                           profile: "WalkthroughProfileV1", start: Mapping,
                           observation: "WalkthroughObservationV1"
                           ) -> "WalkthroughEvidenceVerificationV1": ...


def _sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _text(value):
    return isinstance(value, str) and bool(value.strip())


@dataclass(frozen=True)
class WalkthroughStepV1:
    step_id: str
    required_sources: tuple[str, ...]
    expected: Mapping[str, object]

    def __post_init__(self):
        if (not _text(self.step_id) or not self.required_sources
                or not set(self.required_sources).issubset(_SOURCE_TYPES)
                or len(set(self.required_sources)) != len(self.required_sources)):
            raise ValidationError("Walkthrough step needs a unique ID and supported observation sources.")
        expected = freeze_json(self.expected)
        if not isinstance(expected, Mapping) or not expected:
            raise ValidationError("Walkthrough step needs explicit expected observations.")
        object.__setattr__(self, "expected", expected)


@dataclass(frozen=True)
class WalkthroughScenarioV1:
    scenario_id: str
    criterion_ids: tuple[str, ...]
    steps: tuple[WalkthroughStepV1, ...]
    fixture_id: str
    role: str
    frontend_build_id: str
    backend_build_id: str
    fixture_build_id: str
    environment_sha256: str
    starting_state_sha256: str

    def __post_init__(self):
        if (not _text(self.scenario_id) or not self.criterion_ids
                or any(not _text(value) for value in self.criterion_ids)
                or len(set(self.criterion_ids)) != len(self.criterion_ids)
                or not self.steps or len({item.step_id for item in self.steps}) != len(self.steps)
                or not _text(self.fixture_id) or not _text(self.role)
                or any(not _sha(value) for value in (
                    self.frontend_build_id, self.backend_build_id, self.fixture_build_id,
                    self.environment_sha256, self.starting_state_sha256))):
            raise ValidationError("Walkthrough scenario needs pinned criteria, steps, fixture, builds, and state.")


@dataclass(frozen=True)
class WalkthroughProfileV1:
    profile_id: str
    criterion_ids: tuple[str, ...]
    scenarios: tuple[WalkthroughScenarioV1, ...]
    profile_sha256: str

    def __post_init__(self):
        if (not _text(self.profile_id) or not self.criterion_ids
                or len(set(self.criterion_ids)) != len(self.criterion_ids)
                or not self.scenarios or len({item.scenario_id for item in self.scenarios}) != len(self.scenarios)
                or not _sha(self.profile_sha256)):
            raise ValidationError("Walkthrough profile needs unique criteria, scenarios, and an exact digest.")
        covered = {criterion for scenario in self.scenarios for criterion in scenario.criterion_ids}
        if covered != set(self.criterion_ids):
            raise ValidationError("Walkthrough scenarios must cover the exact required criterion set.")
        if self.profile_sha256 != sha256_bytes(canonical_json(_profile_body(self))):
            raise ValidationError("Walkthrough profile digest does not match its content.")

    @classmethod
    def from_value(cls, value):
        if not isinstance(value, Mapping):
            raise ValidationError("App acceptance profile must be an object.")
        body = dict(value)
        scenario_values = body.pop("scenarios", None)
        scenario_rows = []
        if not isinstance(scenario_values, (list, tuple)):
            raise ValidationError("App acceptance profile needs scenario rows.")
        for raw in scenario_values:
            if not isinstance(raw, Mapping):
                raise ValidationError("Walkthrough scenario rows must be objects.")
            item = dict(raw)
            steps = item.pop("steps", None)
            if not isinstance(steps, (list, tuple)):
                raise ValidationError("Walkthrough scenario needs step rows.")
            item["steps"] = tuple(WalkthroughStepV1(
                step["step_id"], tuple(step["required_sources"]), step["expected"],
            ) for step in steps)
            item["criterion_ids"] = tuple(item["criterion_ids"])
            scenario_rows.append(WalkthroughScenarioV1(**item))
        body["criterion_ids"] = tuple(body["criterion_ids"])
        body["scenarios"] = tuple(scenario_rows)
        return cls(**body)

    def scenario(self, scenario_id):
        for item in self.scenarios:
            if item.scenario_id == scenario_id:
                return item
        raise ValidationError("Walkthrough scenario is not in the frozen acceptance profile.")


@dataclass(frozen=True)
class WalkthroughObservationV1:
    step_id: str
    source_type: str
    actual: Mapping[str, object]
    correlation_id: str | None
    artifact_sha256: str
    observed_at: str
    frontend_build_id: str
    backend_build_id: str
    fixture_build_id: str

    def __post_init__(self):
        if (not _text(self.step_id) or self.source_type not in _SOURCE_TYPES
                or not isinstance(self.actual, Mapping) or not self.actual
                or (self.source_type == "http" and not _text(self.correlation_id))
                or not _sha(self.artifact_sha256) or not _text(self.observed_at)
                or any(not _sha(value) for value in (
                    self.frontend_build_id, self.backend_build_id, self.fixture_build_id))):
            raise ValidationError("Walkthrough observation needs actual bounded evidence and build identity.")
        object.__setattr__(self, "actual", freeze_json(self.actual))

    def to_mapping(self):
        return {
            "step_id": self.step_id, "source_type": self.source_type,
            "actual": json_value(self.actual), "correlation_id": self.correlation_id,
            "artifact_sha256": self.artifact_sha256, "observed_at": self.observed_at,
            "frontend_build_id": self.frontend_build_id,
            "backend_build_id": self.backend_build_id,
            "fixture_build_id": self.fixture_build_id,
        }


@dataclass(frozen=True)
class WalkthroughEvidenceVerificationV1:
    """Host adapter attestation binding an observed step to its artifact and source."""

    adapter_id: str
    run_id: str
    walkthrough_id: str
    profile_sha256: str
    scenario_sha256: str
    source_type: str
    source_reference: str
    source_revision: str
    artifact_sha256: str
    observation_sha256: str
    candidate_commit: str
    source_fingerprint: str
    runtime_sha256: str
    environment_sha256: str
    fixture_id: str
    role: str
    build_ids: Mapping[str, str]

    def __post_init__(self):
        if (not _text(self.adapter_id) or not _text(self.run_id) or not _text(self.walkthrough_id)
                or not _sha(self.profile_sha256) or not _sha(self.scenario_sha256)
                or self.source_type not in _SOURCE_TYPES
                or not _text(self.source_reference) or not _text(self.source_revision)
                or not _sha(self.artifact_sha256) or not _sha(self.observation_sha256)
                or not _text(self.candidate_commit)
                or any(not _sha(value) for value in (
                    self.source_fingerprint, self.runtime_sha256, self.environment_sha256))
                or not _text(self.fixture_id) or not _text(self.role)
                or set(self.build_ids) != {"frontend_build_id", "backend_build_id", "fixture_build_id"}
                or any(not _sha(value) for value in self.build_ids.values())):
            raise ValidationError("Walkthrough host verification needs exact artifact, source, and served-build provenance.")
        object.__setattr__(self, "build_ids", freeze_json(self.build_ids))

    def to_mapping(self):
        body = {
            "adapter_id": self.adapter_id, "run_id": self.run_id,
            "walkthrough_id": self.walkthrough_id, "profile_sha256": self.profile_sha256,
            "scenario_sha256": self.scenario_sha256, "source_type": self.source_type,
            "source_reference": self.source_reference, "source_revision": self.source_revision,
            "artifact_sha256": self.artifact_sha256, "observation_sha256": self.observation_sha256,
            "candidate_commit": self.candidate_commit, "source_fingerprint": self.source_fingerprint,
            "runtime_sha256": self.runtime_sha256, "environment_sha256": self.environment_sha256,
            "fixture_id": self.fixture_id, "role": self.role, "build_ids": dict(self.build_ids),
        }
        return {**body, "verification_sha256": sha256_bytes(canonical_json(body))}

    @classmethod
    def from_value(cls, value):
        if not isinstance(value, Mapping):
            raise ValidationError("Walkthrough evidence needs host verification.")
        fields = {
            "adapter_id", "run_id", "walkthrough_id", "profile_sha256", "scenario_sha256",
            "source_type", "source_reference", "source_revision", "artifact_sha256",
            "observation_sha256", "candidate_commit", "source_fingerprint", "runtime_sha256",
            "environment_sha256", "fixture_id", "role", "build_ids", "verification_sha256",
        }
        if set(value) != fields:
            raise ValidationError("Walkthrough host verification has incomplete provenance.")
        proof = cls(**{key: value[key] for key in fields - {"verification_sha256"}})
        if value["verification_sha256"] != proof.to_mapping()["verification_sha256"]:
            raise ValidationError("Walkthrough host verification digest does not match its provenance.")
        return proof

    def binds(self, observation, start):
        return (
            self.run_id == start["run_id"] and self.walkthrough_id == start["walkthrough_id"]
            and self.profile_sha256 == start["profile_sha256"]
            and self.scenario_sha256 == start["scenario_sha256"]
            and self.source_type == observation.source_type
            and self.artifact_sha256 == observation.artifact_sha256
            and self.observation_sha256 == sha256_bytes(canonical_json(observation.to_mapping()))
            and self.candidate_commit == start["candidate_commit"]
            and self.source_fingerprint == start["source_fingerprint"]
            and self.runtime_sha256 == start["runtime_sha256"]
            and self.environment_sha256 == start["environment_sha256"]
            and self.fixture_id == start["fixture_id"] and self.role == start["role"]
            and dict(self.build_ids) == dict(start["build_ids"])
        )


def make_walkthrough_start(*, run_id: str, walkthrough_id: str, profile: WalkthroughProfileV1,
                           scenario_id: str, candidate_commit: str, source_fingerprint: str,
                           runtime_sha256: str, environment_sha256: str,
                           fixture_id: str, role: str, starting_state_sha256: str,
                           build_ids: Mapping[str, str]) -> dict:
    scenario = profile.scenario(scenario_id)
    if (not _text(run_id) or not _text(walkthrough_id) or not _text(candidate_commit)
            or not _sha(source_fingerprint) or not _sha(runtime_sha256)
            or environment_sha256 != scenario.environment_sha256
            or fixture_id != scenario.fixture_id or role != scenario.role
            or starting_state_sha256 != scenario.starting_state_sha256
            or dict(build_ids) != _scenario_builds(scenario)):
        raise ValidationError("Walkthrough start does not match the pinned run, fixture, and build identities.")
    return {
        "run_id": run_id, "walkthrough_id": walkthrough_id,
        "profile_sha256": profile.profile_sha256, "scenario_id": scenario_id,
        "scenario_sha256": sha256_bytes(canonical_json(_scenario_body(scenario))),
        "criterion_ids": list(scenario.criterion_ids), "candidate_commit": candidate_commit,
        "source_fingerprint": source_fingerprint, "runtime_sha256": runtime_sha256,
        "environment_sha256": environment_sha256, "fixture_id": fixture_id, "role": role,
        "starting_state_sha256": starting_state_sha256,
        "build_ids": dict(build_ids),
    }


def validate_observation(profile: WalkthroughProfileV1, start: Mapping,
                         observation: WalkthroughObservationV1) -> None:
    scenario = profile.scenario(start.get("scenario_id"))
    if start.get("profile_sha256") != profile.profile_sha256:
        raise ValidationError("Walkthrough start uses a different frozen profile.")
    step = next((item for item in scenario.steps if item.step_id == observation.step_id), None)
    if step is None or observation.source_type not in step.required_sources:
        raise ValidationError("Walkthrough observation source or step is not required by the scenario.")
    if any(observation.to_mapping()[key] != start["build_ids"][key]
           for key in ("frontend_build_id", "backend_build_id", "fixture_build_id")):
        raise ValidationError("Walkthrough observation uses a different served build.")
    if not _matches(step.expected, observation.actual):
        raise ValidationError("Walkthrough observation does not satisfy the expected result.")


def finish_walkthrough(profile: WalkthroughProfileV1, start: Mapping,
                       observations: Sequence[WalkthroughObservationV1], *,
                       candidate_commit: str, source_fingerprint: str,
                       runtime_sha256: str, environment_sha256: str,
                       fixture_id: str, role: str, build_ids: Mapping[str, str],
                       verified_evidence: Sequence[WalkthroughEvidenceVerificationV1] = ()) -> dict:
    scenario = profile.scenario(start.get("scenario_id"))
    stale = (start.get("profile_sha256") != profile.profile_sha256
             or candidate_commit != start.get("candidate_commit")
             or source_fingerprint != start.get("source_fingerprint")
             or runtime_sha256 != start.get("runtime_sha256")
             or environment_sha256 != start.get("environment_sha256")
             or fixture_id != start.get("fixture_id") or role != start.get("role")
             or dict(build_ids) != start.get("build_ids"))
    expected_builds = start.get("build_ids", {})
    stale = stale or any(
        observation.frontend_build_id != expected_builds.get("frontend_build_id")
        or observation.backend_build_id != expected_builds.get("backend_build_id")
        or observation.fixture_build_id != expected_builds.get("fixture_build_id")
        for observation in observations
    )
    if stale:
        return {"status": "stale", "blockers": ["walkthrough_identity_changed"],
                "scenario_id": scenario.scenario_id, "criterion_ids": list(scenario.criterion_ids)}
    evidence_valid = len(verified_evidence) == len(observations)
    if evidence_valid:
        evidence_valid = all(
            isinstance(proof, WalkthroughEvidenceVerificationV1) and proof.binds(observation, start)
            for observation, proof in zip(observations, verified_evidence, strict=True)
        )
    observations_by_step: dict[str, list[WalkthroughObservationV1]] = {}
    failures = []
    for observation in observations:
        try:
            validate_observation(profile, start, observation)
            observations_by_step.setdefault(observation.step_id, []).append(observation)
        except ValidationError as exc:
            failures.append(f"{observation.step_id}:{exc}")
    missing = []
    for step in scenario.steps:
        seen_sources = {item.source_type for item in observations_by_step.get(step.step_id, ())}
        absent = set(step.required_sources) - seen_sources
        if absent:
            missing.append(f"{step.step_id}:missing_sources:{','.join(sorted(absent))}")
    evidence_blockers = [] if evidence_valid else ["walkthrough_evidence_unverified"]
    status = "failed" if failures else ("blocked" if missing or evidence_blockers else "passed")
    return {
        "status": status, "blockers": failures + missing + evidence_blockers,
        "scenario_id": scenario.scenario_id, "criterion_ids": list(scenario.criterion_ids),
        "profile_sha256": profile.profile_sha256, "scenario_sha256": start["scenario_sha256"],
        "candidate_commit": start["candidate_commit"],
        "source_fingerprint": start["source_fingerprint"], "runtime_sha256": start["runtime_sha256"],
        "build_ids": dict(start["build_ids"]),
        "observation_shas": [sha256_bytes(canonical_json(item.to_mapping())) for item in observations],
        "evidence_verifications": ([item.to_mapping() for item in verified_evidence]
                                    if evidence_valid else []),
    }


def app_completion_blockers(profile: WalkthroughProfileV1, finished: Sequence[Mapping], *,
                            candidate_commit: str, source_fingerprint: str,
                            runtime_sha256: str) -> tuple[str, ...]:
    latest = {}
    for evidence in finished:
        scenario_id = evidence.get("scenario_id")
        if scenario_id in {scenario.scenario_id for scenario in profile.scenarios}:
            latest[scenario_id] = evidence
    blockers = []
    for scenario in profile.scenarios:
        evidence = latest.get(scenario.scenario_id)
        if evidence is None:
            blockers.append(f"walkthrough_missing:{scenario.scenario_id}")
        elif evidence.get("status") != "passed":
            blockers.append(f"walkthrough_{evidence.get('status', 'unknown')}:{scenario.scenario_id}")
        elif (evidence.get("profile_sha256") != profile.profile_sha256
              or evidence.get("candidate_commit") != candidate_commit
              or evidence.get("source_fingerprint") != source_fingerprint
              or evidence.get("runtime_sha256") != runtime_sha256
              or evidence.get("scenario_sha256") != sha256_bytes(
                  canonical_json(_scenario_body(scenario)))
              or evidence.get("build_ids") != _scenario_builds(scenario)
              or not evidence.get("observation_shas")):
            blockers.append(f"walkthrough_stale:{scenario.scenario_id}")
        else:
            try:
                proofs = [WalkthroughEvidenceVerificationV1.from_value(item)
                          for item in evidence.get("evidence_verifications", ())]
                if (len(proofs) != len(evidence["observation_shas"])
                        or [item.observation_sha256 for item in proofs] != evidence["observation_shas"]
                        or not proofs):
                    raise ValidationError("Walkthrough evidence verification is incomplete.")
            except (TypeError, ValidationError):
                blockers.append(f"walkthrough_unverified:{scenario.scenario_id}")
    return tuple(sorted(blockers))


def _matches(expected: Mapping, actual: Mapping) -> bool:
    for key, value in expected.items():
        if key not in actual:
            return False
        if isinstance(value, Mapping):
            if not isinstance(actual[key], Mapping) or not _matches(value, actual[key]):
                return False
        elif actual[key] != value:
            return False
    return True


def _scenario_builds(scenario):
    return {"frontend_build_id": scenario.frontend_build_id,
            "backend_build_id": scenario.backend_build_id,
            "fixture_build_id": scenario.fixture_build_id}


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


def _profile_body(profile):
    return {"profile_id": profile.profile_id, "criterion_ids": list(profile.criterion_ids),
            "scenarios": [_scenario_body(item) for item in profile.scenarios]}
