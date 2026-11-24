"""Behavior tests for app walkthrough evidence and completion gates."""

import hashlib
import json
import unittest

import test_bundle_core as _context_test_bootstrap  # noqa: F401

from ub_execute.context_bundle.acceptance import (
    WalkthroughObservationV1, WalkthroughProfileV1, app_completion_blockers,
    finish_walkthrough, make_walkthrough_start, validate_observation,
)
from ub_execute.context_bundle.errors import ValidationError
from ub_execute.context_bundle.identity import canonical_json


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def profile():
    raw = {
        "profile_id": "fixture-app-v1",
        "criterion_ids": ["CRIT-A", "CRIT-B"],
        "scenarios": [{
            "scenario_id": "SC-A", "criterion_ids": ["CRIT-A", "CRIT-B"],
            "fixture_id": "fixture-copy-a", "role": "editor",
            "frontend_build_id": sha("frontend"), "backend_build_id": sha("backend"),
            "fixture_build_id": sha("fixture"), "environment_sha256": sha("environment"),
            "starting_state_sha256": sha("starting-state"),
            "steps": [{"step_id": "create", "required_sources": ["browser", "http", "database"],
                       "expected": {"status": 201, "id": 6, "title": "New task"}}],
        }],
    }
    raw["profile_sha256"] = sha256_bytes(canonical_json(raw))
    return WalkthroughProfileV1.from_value(raw)


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def start(profile_value=None):
    profile_value = profile_value or profile()
    scenario = profile_value.scenario("SC-A")
    return make_walkthrough_start(
        run_id="run-1", walkthrough_id="walk-1", profile=profile_value,
        scenario_id="SC-A", candidate_commit="commit-1", source_fingerprint=sha("source"),
        runtime_sha256=sha("runtime"), environment_sha256=scenario.environment_sha256,
        fixture_id=scenario.fixture_id, role=scenario.role,
        starting_state_sha256=scenario.starting_state_sha256,
        build_ids={"frontend_build_id": scenario.frontend_build_id,
                   "backend_build_id": scenario.backend_build_id,
                   "fixture_build_id": scenario.fixture_build_id},
    )


def observation(source, *, status=201, build_suffix="frontend"):
    value = profile().scenario("SC-A")
    return WalkthroughObservationV1(
        step_id="create", source_type=source,
        actual={"status": status, "id": 6, "title": "New task"},
        correlation_id="corr-1" if source == "http" else None,
        artifact_sha256=sha("artifact-" + source), observed_at="2026-11-18T00:00:00Z",
        frontend_build_id=sha(build_suffix), backend_build_id=value.backend_build_id,
        fixture_build_id=value.fixture_build_id,
    )


def finish_identity(began):
    return {"environment_sha256": began["environment_sha256"],
            "fixture_id": began["fixture_id"], "role": began["role"]}


class WalkthroughEvidenceTests(unittest.TestCase):
    def test_nested_observation_is_plain_json_after_freezing(self):
        item = observation("browser")
        value = item.to_mapping()
        value["actual"] = {"rows": [{"title": "New task", "tags": ["ready"]}]}
        nested = WalkthroughObservationV1(**value)
        encoded = json.dumps(nested.to_mapping())
        self.assertEqual(json.loads(encoded)["actual"], value["actual"])
        self.assertEqual(nested.to_mapping()["actual"], value["actual"])

    def test_caller_asserted_observations_cannot_pass_without_host_verification(self):
        profile_value = profile()
        began = start(profile_value)
        observations = tuple(observation(source) for source in ("browser", "http", "database"))
        for item in observations:
            validate_observation(profile_value, began, item)
        result = finish_walkthrough(
            profile_value, began, observations, candidate_commit="commit-1",
            source_fingerprint=sha("source"), runtime_sha256=sha("runtime"),
            **finish_identity(began),
            build_ids=began["build_ids"],
        )
        self.assertEqual("blocked", result["status"])
        self.assertIn("walkthrough_evidence_unverified", result["blockers"])
        self.assertEqual(["CRIT-A", "CRIT-B"], result["criterion_ids"])
        self.assertEqual(3, len(result["observation_shas"]))
        forged = finish_walkthrough(
            profile_value, began, observations, candidate_commit="commit-1",
            source_fingerprint=sha("source"), runtime_sha256=sha("runtime"),
            **finish_identity(began), build_ids=began["build_ids"],
            verified_evidence=({"adapter_id": "caller-asserted"},) * len(observations),
        )
        self.assertEqual("blocked", forged["status"])
        self.assertIn("walkthrough_evidence_unverified", forged["blockers"])

    def test_missing_database_observation_blocks(self):
        profile_value, began = profile(), start()
        result = finish_walkthrough(
            profile_value, began, (observation("browser"), observation("http")),
            candidate_commit="commit-1", source_fingerprint=sha("source"),
            runtime_sha256=sha("runtime"), **finish_identity(began), build_ids=began["build_ids"],
        )
        self.assertEqual("blocked", result["status"])
        self.assertIn("create:missing_sources:database", result["blockers"])

    def test_failed_assertion_and_test_only_evidence_cannot_pass(self):
        profile_value, began = profile(), start()
        with self.assertRaises(ValidationError):
            validate_observation(profile_value, began, observation("test_runner"))
        with self.assertRaisesRegex(ValidationError, "expected result"):
            validate_observation(profile_value, began, observation("http", status=500))
        result = finish_walkthrough(
            profile_value, began, (observation("browser"), observation("http", status=500),
                                   observation("database")),
            candidate_commit="commit-1", source_fingerprint=sha("source"),
            runtime_sha256=sha("runtime"), **finish_identity(began), build_ids=began["build_ids"],
        )
        self.assertEqual("failed", result["status"])

    def test_stale_build_or_candidate_marks_evidence_stale(self):
        profile_value, began = profile(), start()
        with self.assertRaisesRegex(ValidationError, "different served build"):
            validate_observation(profile_value, began, observation("browser", build_suffix="stale"))
        result = finish_walkthrough(
            profile_value, began, (), candidate_commit="changed-commit",
            source_fingerprint=sha("changed-source"), runtime_sha256=sha("runtime"),
            **finish_identity(began),
            build_ids=began["build_ids"],
        )
        self.assertEqual("stale", result["status"])
        changed_environment = finish_walkthrough(
            profile_value, began, (), candidate_commit="commit-1",
            source_fingerprint=sha("source"), runtime_sha256=sha("runtime"),
            environment_sha256=sha("changed-environment"),
            fixture_id=began["fixture_id"], role=began["role"],
            build_ids=began["build_ids"],
        )
        self.assertEqual("stale", changed_environment["status"])
        stale_observation = finish_walkthrough(
            profile_value, began, (observation("browser", build_suffix="stale"),),
            candidate_commit="commit-1", source_fingerprint=sha("source"),
            runtime_sha256=sha("runtime"), **finish_identity(began),
            build_ids=began["build_ids"],
        )
        self.assertEqual("stale", stale_observation["status"])

    def test_http_observation_requires_correlation_and_digest(self):
        profile_value, began = profile(), start()
        raw = observation("http").to_mapping()
        raw["correlation_id"] = None
        with self.assertRaises(ValidationError):
            WalkthroughObservationV1(**raw)

    def test_completion_requires_current_pass_for_each_scenario(self):
        profile_value, began = profile(), start()
        passed = finish_walkthrough(
            profile_value, began, tuple(observation(source) for source in ("browser", "http", "database")),
            candidate_commit="commit-1", source_fingerprint=sha("source"),
            runtime_sha256=sha("runtime"), **finish_identity(began), build_ids=began["build_ids"],
        )
        blockers = app_completion_blockers(
            profile_value, (passed,), candidate_commit="commit-1",
            source_fingerprint=sha("source"), runtime_sha256=sha("runtime"),
        )
        self.assertIn("walkthrough_blocked:SC-A", blockers)
        forged_pass = {**passed, "status": "passed"}
        self.assertIn("walkthrough_unverified:SC-A", app_completion_blockers(
            profile_value, (forged_pass,), candidate_commit="commit-1",
            source_fingerprint=sha("source"), runtime_sha256=sha("runtime"),
        ))
        self.assertIn("walkthrough_missing:SC-A", app_completion_blockers(
            profile_value, (), candidate_commit="commit-1",
            source_fingerprint=sha("source"), runtime_sha256=sha("runtime"),
        ))
        self.assertIn("walkthrough_blocked:SC-A", app_completion_blockers(
            profile_value, (passed,), candidate_commit="other-commit",
            source_fingerprint=sha("source"), runtime_sha256=sha("runtime"),
        ))

    def test_profile_rejects_unlinked_criteria_and_tampered_hash(self):
        profile_value = profile()
        raw = {
            "profile_id": profile_value.profile_id,
            "criterion_ids": ["CRIT-A"],
            "scenarios": [], "profile_sha256": profile_value.profile_sha256,
        }
        with self.assertRaises(ValidationError):
            WalkthroughProfileV1.from_value(raw)


if __name__ == "__main__":
    unittest.main()
