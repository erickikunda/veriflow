import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from veriflow.fleet import runner
from veriflow.fleet.queue import QueueService
from veriflow.pipeline_summary import repository_summary

ROOT = Path(__file__).parents[2]
POLICY = json.loads((ROOT / "examples/fleet-policy-discovery-only.json").read_text())
NOW = datetime.now(UTC).isoformat()


def claim(stage="acquire", source=None, policy=POLICY):
    job = {
        "job_id": "job-00000001",
        "tenant_id": "tenant-a00",
        "scan_id": "scan-00000001",
        "stage": stage,
        "logical_key": stage,
        "state": "running",
        "priority": 50,
        "eligible_at": NOW,
        "resource_class": "standard",
        "required_capabilities": [],
        "retry_limit": 2,
        "attempts_used": 1,
        "execution_epoch": 1,
    }
    attempt = {
        "attempt_id": "att-00000001",
        "job_id": "job-00000001",
        "attempt_number": 1,
        "owner": "w1",
        "generation": 1,
        "execution_epoch": 1,
        "lease_expires_at": NOW,
        "started_at": NOW,
    }
    if stage == "acquire":
        stage_input = {
            "kind": "acquisition",
            "source": source
            or {"integration_id": "integration-retained", "kind": "retained", "locator": "a.zip"},
            "max_archive_bytes": 64,
        }
    else:
        reference = {"sha256": "a" * 64, "length": 3, "media_type": "application/zip"}
        stage_input = {
            "kind": "scan",
            "identity": {"kind": "archive", "sha256": "a" * 64},
            "archive": {"artifact_id": "art-00000001", **reference},
            "receipt": {
                "artifact_id": "art-00000002",
                "sha256": "e" * 64,
                "length": 2,
                "media_type": "application/json",
            },
        }
    return {
        "job": job,
        "attempt": attempt,
        "policy_settings": policy,
        "policy_digest": "c" * 64,
        "input": stage_input,
    }


def workspace(tmp_path, document, retained=None):
    folder = tmp_path / "ws"
    (folder / "input").mkdir(parents=True)
    request = {
        "claim": document,
        "expected_profiles": [],
        "pipeline": {},
        "joern_home": "/not-used",
        "retained_root": None if retained is None else str(retained),
        "retained_integrations": ["integration-retained"],
        "tool_identity": "d" * 64,
    }
    (folder / "request.json").write_text(json.dumps(request))
    return folder


def outcome(folder):
    if (folder / "result.json").exists():
        return json.loads((folder / "result.json").read_text())
    return json.loads((folder / "failure.json").read_text())


def test_retained_acquisition_writes_archive_receipt_and_identity(tmp_path):
    retained = tmp_path / "retained"
    retained.mkdir()
    (retained / "a.zip").write_bytes(b"PK\x03\x04data")
    folder = workspace(tmp_path, claim(), retained)
    assert runner.run(folder) == 0
    result = outcome(folder)
    assert [f["path"] for f in result["files"]] == ["source.zip", "receipt.json"]
    assert result["files"][0]["access"] == "source"
    assert result["input"]["kind"] == "archive"
    receipt = json.loads((folder / "output" / "receipt.json").read_text())
    assert receipt["kind"] == "retained" and str(retained) not in json.dumps(receipt)


@pytest.mark.parametrize(
    ("setup", "source", "reason"),
    [
        ("big", None, "archive_too_large"),
        ("empty", None, "archive_empty"),
        ("link", None, "retained_archive_unavailable"),
        ("missing", None, "retained_archive_unavailable"),
        (
            "ok",
            {"integration_id": "integration-other", "kind": "retained", "locator": "a.zip"},
            "integration_not_available",
        ),
        (
            "ok",
            {"integration_id": "integration-retained", "kind": "git", "locator": "org/repo"},
            "integration_not_available",
        ),
        (
            "ok",
            {"integration_id": "integration-retained", "kind": "retained", "locator": "a.rar"},
            "unsupported_archive_type",
        ),
    ],
)
def test_retained_acquisition_refusals(tmp_path, setup, source, reason):
    retained = tmp_path / "retained"
    retained.mkdir()
    outside = tmp_path / "outside.zip"
    outside.write_bytes(b"PK")
    if setup == "big":
        (retained / "a.zip").write_bytes(b"x" * 65)
    elif setup == "empty":
        (retained / "a.zip").write_bytes(b"")
    elif setup == "link":
        (retained / "a.zip").symlink_to(outside)
    elif setup == "ok":
        (retained / "a.zip").write_bytes(b"PK")
    folder = workspace(tmp_path, claim(source=source), retained)
    assert runner.run(folder) == 3
    assert outcome(folder) == {
        "schema_version": "1",
        "category": "input_rejected",
        "reason_code": reason,
    }


def test_bad_request_and_model_use_are_refused(tmp_path):
    folder = tmp_path / "bad"
    folder.mkdir()
    (folder / "request.json").write_text("{}")
    assert runner.run(folder) == 2
    assert outcome(folder)["reason_code"] == "bad_request"
    advisory = json.loads((ROOT / "examples/fleet-policy-advisory.json").read_text())
    folder = workspace(tmp_path, claim("repository_scan", policy=advisory))
    assert runner.run(folder) == 3
    assert outcome(folder)["reason_code"] == "model_use_not_available"


def test_changed_input_bytes_are_refused(tmp_path):
    folder = workspace(tmp_path, claim("repository_scan"))
    (folder / "input" / "source.zip").write_bytes(b"abc")
    assert runner.run(folder) == 3
    assert outcome(folder)["category"] == "artifact_invalid"


def test_every_expected_profile_gets_an_outcome():
    expected = ["java/default", "java/a-v1", "java/b-v1", "go/default", "python/default"]
    summary = {
        "detected_languages": ["java", "go"],
        "profiles": [
            {"language": "java", "discovery_profile": "default", "status": "scanned"},
            {"language": "java", "discovery_profile": "a-v1", "status": "scan_failed"},
            {
                "language": "java",
                "discovery_profile": "b-v1",
                "status": "scanned",
                "export_error": "x",
            },
        ],
    }
    found = {
        r.profile_id: (r.outcome.value, r.reason_code) for r in runner.coverage(expected, summary)
    }
    assert found == {
        "java/default": ("completed", None),
        "java/a-v1": ("failed", "scan_failed"),
        "java/b-v1": ("failed", "report_not_published"),
        "go/default": ("skipped", "not_planned"),
        "python/default": ("skipped", "language_not_detected"),
    }


def test_report_files_skip_local_files_links_and_unknown_types(tmp_path):
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / "report.json").write_text("{}")
    (tmp_path / "intake.csv").write_text("x")
    (tmp_path / "steps.log").write_text("x")
    (tmp_path / "notes.bin").write_text("x")
    (tmp_path / "link.json").symlink_to(tmp_path / "p" / "report.json")
    assert [f.path for f in runner.report_files(tmp_path)] == ["p/report.json"]


def test_expected_profiles_follow_the_policy():
    auto = QueueService.expected_profiles(POLICY)
    assert "java/default" in auto and len(auto) == len(set(auto))
    chosen = QueueService.expected_profiles(POLICY | {"profiles": ["python/default"]})
    assert chosen == ["python/default"]


def test_discovery_only_summary_reports_a_gap_not_a_problem():
    state = {
        "repo_id": "r",
        "row_number": 2,
        "run_id": "run",
        "snapshot_id": "snap",
        "detected_languages": ["java"],
        "profiles": [
            {
                "language": "java",
                "discovery_profile": "default",
                "status": "scanned",
                "review_policy": "x",
                "candidate_count": 1,
                "report": {
                    "report_id": "rep",
                    "candidates": [
                        {
                            "latest_advisory": "not_triaged",
                            "triage_history": [],
                            "rule_id": "r",
                            "fingerprint": "f",
                        }
                    ],
                },
            }
        ],
        "triage": {"states": {}, "provider_calls": 0, "stopped": "advisory_disabled"},
    }
    options = SimpleNamespace(
        config=None,
        advisory=False,
        unmetered=False,
        allow_degraded_evidence=False,
        discovery=None,
    )
    summary = repository_summary(state, options)
    assert summary["status"] == "completed"
    assert summary["advisory"] == "disabled_by_policy" and summary["provider"] is None
    assert any("disabled by policy" in gap for gap in summary["coverage_gaps"])
