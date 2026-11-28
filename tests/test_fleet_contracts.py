import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from veriflow.domain import VeriFlowError
from veriflow.fleet import config, policies
from veriflow.fleet.contracts import (
    Capability,
    JobRecord,
    ProgressUpdate,
    ResultManifest,
    digest,
)
from veriflow.fleet.policies import execution_plan, policy_digest, validate

ROOT = Path(__file__).parents[1]
EXAMPLES = ROOT / "examples"
JOURNEYS = json.loads((ROOT / "tests/fixtures/fleet/operator-journeys.json").read_text())
CONFIG = json.loads((EXAMPLES / "fleet-config.json").read_text())
OFF = json.loads((EXAMPLES / "fleet-policy-discovery-only.json").read_text())
ADVISORY = json.loads((EXAMPLES / "fleet-policy-advisory.json").read_text())


def write_config(tmp_path, document):
    path = tmp_path / "fleet.json"
    path.write_text(json.dumps(document))
    return path


@pytest.fixture
def catalog(tmp_path):
    return config.load(write_config(tmp_path, CONFIG)).catalog


def changed(document, path, value):
    result = copy.deepcopy(document)
    target = result
    *parents, last = path
    for key in parents:
        target = target[key]
    if value is KeyError:
        del target[last]
    else:
        target[last] = value
    return result


# Capabilities and configuration


def test_capability_names_are_stable():
    assert [c.value for c in Capability] == [
        "fleet.read",
        "scan.submit",
        "scan.control",
        "policy.write",
        "policy.publish",
        "schedule.write",
        "budget.read",
        "budget.write",
        "fleet.admin",
        "fleet.health.read",
        "artifact.source.read",
        "audit.read",
        "worker.claim",
    ]
    assert set(JOURNEYS["capabilities"]) == {c.value for c in Capability}


def test_example_config_loads(tmp_path):
    loaded = config.load(write_config(tmp_path, CONFIG))
    assert loaded.deployment_profile == "development"
    assert loaded.catalog.model("synthetic-hosted").provider == "anthropic"


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (["schema_version"], "2"),
        (["config_kind"], "other"),
        (["catalog", "limits", "max_retry_ceiling"], 11),
        (["catalog", "limits", "max_triage_concurrency"], 1000),
        (["catalog", "limits", "max_rows_per_submission"], 10_000),
        (["catalog", "resource_classes", 0, "joern_heap_mb"], 8192),
        (["catalog", "resource_classes", 0, "max_overall_deadline_seconds"], 10**9),
        (["catalog", "tools", "joern_path"], "/usr/local/bin/joern"),
        (["catalog", "resource_classes", 0, "image"], "registry.example/scanner:latest"),
        (["catalog", "model_references", 0, "endpoint"], "https://attacker.example"),
        (["catalog", "model_references", 0, "allowed_classifications"], ["secret-tier"]),
        (["catalog", "model_references", 0, "credential_reference"], None),
        (["bindings", 0, "tenant_id"], "tenant-zzz"),
        (["bindings", 4, "capabilities"], ["worker.claim", "fleet.read"]),
        (["bindings", 1, "capabilities"], ["fleet.read", "worker.claim"]),
        (["bindings", 0, "capabilities"], ["fleet.everything"]),
        (["artifact_backend"], {"kind": "gcs", "prefix": ""}),
        (["artifact_backend"], {"kind": "filesystem", "prefix": ""}),
        (["artifact_backend"], {"kind": "gcs", "bucket": "b-test", "directory": "x"}),
        (["artifact_backend", "prefix"], "a/../b"),
        (["artifact_backend", "orphan_grace_seconds"], 60),
        (["artifact_backend", "orphan_cleanup"], "always"),
    ],
)
def test_config_rejects_unsafe_or_unbounded_values(tmp_path, path, value):
    with pytest.raises(VeriFlowError, match="Fleet configuration is invalid"):
        config.load(write_config(tmp_path, changed(CONFIG, path, value)))


@pytest.mark.parametrize(
    "key", ["api_key", "client_secret", "password", "access_token", "privateKey", "apiKey"]
)
def test_config_rejects_secret_values_without_echoing_them(tmp_path, key):
    value = "sk-" + "Z" * 40
    document = changed(CONFIG, ["catalog", "model_references", 0, key], value)
    with pytest.raises(VeriFlowError, match="secret-like fields") as caught:
        config.load(write_config(tmp_path, document))
    assert value not in str(caught.value)


def test_validation_errors_do_not_echo_values(tmp_path):
    value = "https://user:hunter2@db.example/fleet"
    with pytest.raises(VeriFlowError) as caught:
        config.load(write_config(tmp_path, changed(CONFIG, ["database_url_env"], value)))
    assert "hunter2" not in str(caught.value)


def test_production_rejects_development_settings(tmp_path):
    production = changed(CONFIG, ["deployment_profile"], "production")
    with pytest.raises(VeriFlowError, match="invalid"):
        config.load(write_config(tmp_path, production))
    production["development_credentials"] = False
    with pytest.raises(VeriFlowError, match="invalid"):
        config.load(write_config(tmp_path, production))
    production["artifact_backend"] = {"kind": "gcs", "bucket": "fleet-artifacts", "prefix": ""}
    assert config.load(write_config(tmp_path, production)).deployment_profile == "production"


def test_changed_profile_catalog_is_refused(tmp_path):
    document = changed(CONFIG, ["catalog", "profile_catalog_sha256"], "0" * 64)
    with pytest.raises(VeriFlowError, match="profile catalog changed"):
        config.load(write_config(tmp_path, document))


def test_profile_catalog_identity_pins_query_digests(monkeypatch):
    before = config.profile_catalog_sha256()
    first = config.profile_catalog()[0]
    edited = [{**first, "query_sha256": "f" * 64}, *config.profile_catalog()[1:]]
    monkeypatch.setattr(config, "profile_catalog", lambda: edited)
    assert config.profile_catalog_sha256() != before


def test_wrong_joern_version_is_refused(tmp_path):
    document = changed(CONFIG, ["catalog", "tools", "joern_version"], "4.0.1")
    with pytest.raises(VeriFlowError, match="Joern version"):
        config.load(write_config(tmp_path, document))


# Policies


def test_example_policies_validate(catalog):
    for document in (OFF, ADVISORY):
        settings, errors = validate(document, catalog)
        assert errors == [] and settings is not None


def fields(document, catalog):
    settings, errors = validate(document, catalog)
    assert settings is None
    return {(error.field, error.code) for error in errors}


@pytest.mark.parametrize(
    ("base", "path", "value", "expected"),
    [
        (OFF, ["template_version"], 2, ("template_version", "literal_error")),
        (OFF, ["template_id"], "custom", ("template_id", "literal_error")),
        (OFF, ["model_mode"], "unmetered", ("model_mode", "literal_error")),
        (OFF, ["model_mode"], KeyError, ("model_mode", "missing")),
        (OFF, ["retry_ceiling"], 99, ("retry_ceiling", "less_than_equal")),
        (OFF, ["retry_ceiling"], 5, ("retry_ceiling", "too_large")),
        (OFF, ["triage_concurrency"], 16, ("triage_concurrency", "too_large")),
        (OFF, ["resource_class"], "gpu", ("resource_class", "not_approved")),
        (OFF, ["profiles"], ["python/not-a-profile-v1"], ("profiles.0", "not_approved")),
        (OFF, ["classifications"], ["restricted"], ("classifications.0", "not_approved")),
        (OFF, ["model_reference"], "synthetic-hosted", ("model_reference", "not_allowed")),
        (OFF, ["source_transmission"], "approved_gateway", ("source_transmission", "not_allowed")),
        (OFF, ["evidence_mode"], "degraded_allowed", ("evidence_mode", "not_allowed")),
        (OFF, ["ungated_triage"], True, ("ungated_triage", "not_allowed")),
        (OFF, ["model_caps", "max_requests"], 5, ("model_caps", "not_allowed")),
        (
            OFF,
            ["deadlines", "overall_deadline_seconds"],
            9000,
            ("deadlines.overall_deadline_seconds", "too_large"),
        ),
        (OFF, ["command"], "rm -rf /", ("command", "extra_forbidden")),
        (OFF, ["joern_home"], "/opt/joern", ("joern_home", "extra_forbidden")),
        (OFF, ["image"], "evil:latest", ("image", "extra_forbidden")),
        (OFF, ["unmetered"], True, ("unmetered", "extra_forbidden")),
        (ADVISORY, ["model_reference"], None, ("model_reference", "required")),
        (ADVISORY, ["model_reference"], "unknown-model", ("model_reference", "not_approved")),
        (ADVISORY, ["source_transmission"], "none", ("source_transmission", "required")),
        (ADVISORY, ["model_caps", "max_micro_usd"], 0, ("model_caps", "required")),
        (
            ADVISORY,
            ["model_caps", "max_micro_usd"],
            10**11,
            ("model_caps.max_micro_usd", "too_large"),
        ),
        (
            ADVISORY,
            ["classifications"],
            ["internal"],
            ("classifications.0", "not_allowed_for_model"),
        ),
    ],
)
def test_unsupported_policies_are_field_errors(catalog, base, path, value, expected):
    assert expected in fields(changed(base, path, value), catalog)


def test_discovery_mode_takes_no_advisory_triage(catalog):
    document = changed(ADVISORY, ["model_mode"], "discovery")
    document["ungated_triage"] = True
    assert ("ungated_triage", "not_allowed") in fields(document, catalog)


def test_policy_secret_fields_are_rejected_without_values(catalog):
    document = changed(ADVISORY, ["api_key"], "sk-" + "Q" * 40)
    settings, errors = validate(document, catalog)
    assert settings is None
    assert [(e.field, e.code) for e in errors] == [("api_key", "secret_field")]
    assert "QQQQ" not in json.dumps([e.as_dict() for e in errors])


def test_policy_identity_ignores_key_order(catalog):
    reordered = json.loads(json.dumps(OFF, sort_keys=True))
    reordered = dict(reversed(list(reordered.items())))
    first, _ = validate(OFF, catalog)
    second, _ = validate(reordered, catalog)
    assert policy_digest(first, catalog) == policy_digest(second, catalog)
    assert digest({"a": 1, "b": [1, 2]}) == digest({"b": [1, 2], "a": 1})


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (["profiles"], ["python/python-flask-sql-v1"]),
        (["deadlines", "query_timeout_seconds"], 601),
        (["retry_ceiling"], 1),
        (["resource_class"], "large"),
        (["result_reuse"], "same_identity"),
    ],
)
def test_policy_identity_changes_with_relevant_settings(catalog, path, value):
    base, _ = validate(OFF, catalog)
    other, errors = validate(changed(OFF, path, value), catalog)
    assert errors == []
    assert policy_digest(base, catalog) != policy_digest(other, catalog)


def test_policy_identity_changes_with_catalog_but_not_credential_rotation(catalog):
    settings, _ = validate(ADVISORY, catalog)
    before = policy_digest(settings, catalog)
    model = catalog.model_references[0]
    rotated = catalog.model_copy(
        update={"model_references": (model.model_copy(update={"credential_reference": "rotated"}),)}
    )
    assert policy_digest(settings, rotated) == before
    newer = catalog.model_copy(
        update={"model_references": (model.model_copy(update={"version": 2}),)}
    )
    assert policy_digest(settings, newer) != before
    tools = catalog.model_copy(
        update={"tools": catalog.tools.model_copy(update={"image_digest": "sha256:" + "a" * 64})}
    )
    assert policy_digest(settings, tools) != before
    bigger = catalog.resource_classes[0].model_copy(update={"joern_heap_mb": 6144})
    heap = catalog.model_copy(update={"resource_classes": (bigger, *catalog.resource_classes[1:])})
    assert policy_digest(settings, heap) != before


def test_auto_selection_pins_every_auto_profile_query(catalog):
    settings, _ = validate(OFF, catalog)
    identity = policies.identity(settings, catalog)
    auto = [i for i in config.profile_catalog() if i["selection"] == "auto"]
    assert identity["profiles"] == [[i["profile_id"], i["query_sha256"]] for i in auto]


def test_execution_plan_inherits_no_local_default(catalog):
    from veriflow.csv_pipeline import PipelineOptions

    settings, _ = validate(OFF, catalog)
    plan = execution_plan(settings, catalog)
    assert not plan.advisory_enabled and not plan.discovery_enabled
    assert plan.pipeline["unmetered"] is False
    assert plan.pipeline["allow_degraded_evidence"] is False
    assert plan.pipeline["ungated_triage"] is False
    assert plan.pipeline["joern_heap_mb"] == 4096
    assert plan.pipeline["budget_micro_usd"] == 0 and plan.pipeline["max_requests"] == 0
    # Every field the plan sets is a real PipelineOptions field.
    assert set(plan.pipeline) <= set(PipelineOptions.__dataclass_fields__)
    advisory, _ = validate(ADVISORY, catalog)
    plan = execution_plan(advisory, catalog)
    assert plan.advisory_enabled and not plan.discovery_enabled
    assert plan.pipeline["triage_concurrency"] == 4


# Records


def job(**changes):
    return {
        "job_id": "job-00000001",
        "tenant_id": "tenant-a00",
        "scan_id": "scan-0000001",
        "stage": "repository_scan",
        "logical_key": "scan-0000001:repository_scan",
        "state": "queued",
        "priority": 50,
        "eligible_at": "2026-11-04T00:00:00Z",
        "resource_class": "standard",
        "required_capabilities": ["joern-4.0.625"],
        "retry_limit": 2,
        "attempts_used": 0,
        "execution_epoch": 1,
        **changes,
    }


def test_job_record_requires_reason_exactly_when_blocked():
    JobRecord.model_validate_json(json.dumps(job()))
    JobRecord.model_validate_json(json.dumps(job(state="blocked", blocked_reason="budget")))
    for document in (job(state="blocked"), job(blocked_reason="budget")):
        with pytest.raises(ValidationError):
            JobRecord.model_validate_json(json.dumps(document))
    with pytest.raises(ValidationError):
        JobRecord.model_validate_json(json.dumps(job(schema_version="2")))


def progress(**changes):
    return {
        "scan_id": "scan-0000001",
        "job_id": "job-00000001",
        "attempt_id": "attempt-0001",
        "generation": 1,
        "execution_epoch": 1,
        "sequence": 3,
        "phase": "scan",
        "language": "python",
        "profile": "python-flask-path-v1",
        "state": "running",
        "observed_at": "2026-11-04T00:00:05Z",
        **changes,
    }


@pytest.mark.parametrize(
    "change",
    [
        {"completed_units": 3},
        {"completed_units": 9, "total_units": 3, "unit": "profiles"},
        {"profile": None},
        {"sequence": 0},
        {"phase": "invented"},
        {"percent": 50},
    ],
)
def test_progress_rejects_inconsistent_updates(change):
    with pytest.raises(ValidationError):
        ProgressUpdate.model_validate_json(json.dumps(progress(**change)))


def test_progress_accepts_counted_profiles():
    update = ProgressUpdate.model_validate_json(
        json.dumps(progress(completed_units=7, total_units=12, unit="profiles"))
    )
    assert update.total_units == 12


def manifest(**changes):
    return {
        "tenant_id": "tenant-a00",
        "scan_id": "scan-0000001",
        "job_id": "job-00000001",
        "attempt_id": "attempt-0001",
        "generation": 1,
        "execution_epoch": 1,
        "input": {"kind": "archive", "sha256": "a" * 64},
        "policy_digest": "b" * 64,
        "tool_identity": "c" * 64,
        "local_ids": {"report:3f2a-11": "report-000001"},
        "files": [
            {
                "path": "python-default/report.json",
                "sha256": "d" * 64,
                "length": 10,
                "media_type": "application/json",
                "access": "report",
            }
        ],
        "expected_profiles": ["python/default", "python/python-flask-path-v1"],
        "coverage": [
            {"profile_id": "python/default", "outcome": "completed"},
            {"profile_id": "python/python-flask-path-v1", "outcome": "failed", "reason_code": "x"},
        ],
        **changes,
    }


def test_result_manifest_accepts_a_complete_result():
    parsed = ResultManifest.model_validate_json(json.dumps(manifest()))
    assert parsed.security_verdict == "not_adjudicated"
    assert len(parsed.manifest_digest) == 64


def bad_file(**changes):
    return {**manifest()["files"][0], **changes}


@pytest.mark.parametrize(
    "change",
    [
        {"files": [bad_file(path="../escape.json")]},
        {"files": [bad_file(path="/abs.json")]},
        {"files": [bad_file(path="a//b.json")]},
        {"files": [bad_file(path="a\\b.json")]},
        {"files": [bad_file(path="https://example.test/x")]},
        {"files": [bad_file(), bad_file()]},
        {"files": [bad_file(media_type="application/x-sh")]},
        {"files": [bad_file(sha256="etag-not-a-digest")]},
        {"files": [bad_file(length=10**12)]},
        {"files": [bad_file(path=f"f{i}.json") for i in range(513)]},
        {"coverage": [{"profile_id": "python/default", "outcome": "completed"}]},
        {"expected_profiles": ["python/default"]},
        {"security_verdict": "clean"},
        {"schema_version": "2"},
    ],
)
def test_result_manifest_rejects_unsafe_or_incomplete_results(change):
    with pytest.raises(ValidationError):
        ResultManifest.model_validate_json(json.dumps(manifest(**change)))


def test_fleet_contracts_need_no_fleet_extras():
    # A local install without the fleet extra must still import every F01 module.
    code = (
        "import sys\n"
        "for name in ('fastapi','starlette','jinja2','psycopg','authlib','uvicorn',"
        "'google','prometheus_client','multipart'):\n"
        "    sys.modules[name] = None\n"
        "import veriflow.cli\n"
        "import veriflow.fleet.config, veriflow.fleet.contracts, veriflow.fleet.policies\n"
        "import veriflow.fleet.interfaces, veriflow.fleet.schemas, veriflow.fleet.measurement\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr[-2000:]
