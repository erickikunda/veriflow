import json
from pathlib import Path
from types import SimpleNamespace

from veriflow.pipeline_summary import repository_summary, run_summary

FLEET = Path(__file__).parent / "fixtures" / "fleet"
BASELINE = json.loads((FLEET / "report-field-baseline.json").read_text())
JOURNEYS = json.loads((FLEET / "operator-journeys.json").read_text())


def summaries():
    options = SimpleNamespace(
        config=SimpleNamespace(provider="replay", model="m"),
        unmetered=True,
        allow_degraded_evidence=True,
        discovery=None,
    )
    state = {
        "repo_id": "r",
        "row_number": 2,
        "run_id": None,
        "snapshot_id": None,
        "detected_languages": [],
        "profiles": [],
        "discovery": None,
        "triage": None,
        "ledger": None,
        "failure": None,
    }
    repo = repository_summary(state, options)
    run = run_summary([repo], options, started_at="t", duration_seconds=1.0, manifest_name="m")
    return repo, run


def test_summary_fields_keep_the_recorded_baseline():
    repo, run = summaries()
    recorded = BASELINE["pipeline_repository_summary"]
    # New fields are allowed; a removed field would hide information from fleet views.
    assert set(recorded["fields"]) <= set(repo)
    assert set(recorded["stats"]) <= set(repo["stats"])
    assert set(BASELINE["pipeline_run_summary"]["fields"]) <= set(run)
    assert set(BASELINE["pipeline_run_summary"]["totals"]) <= set(run["totals"])


def test_summaries_keep_coverage_honesty():
    honesty = BASELINE["coverage_honesty"]
    for summary in summaries():
        assert summary["verified_finding_count"] is honesty["verified_finding_count"]
        assert summary["security_verdict"] == honesty["security_verdict"]
        assert summary["status"] in honesty["repository_status_values"]
    repo, _ = summaries()
    assert set(honesty["must_display"]) <= set(repo)


def test_journeys_use_declared_roles_and_capabilities():
    capabilities = set(JOURNEYS["capabilities"])
    principals = {role["principal"]: role for role in JOURNEYS["roles"]}
    assert len(principals) == len(JOURNEYS["roles"])
    for role in JOURNEYS["roles"]:
        assert set(role["capabilities"]) <= capabilities
        assert role["tenant"] in JOURNEYS["tenants"] or role.get("service")
    ids = [journey["id"] for journey in JOURNEYS["journeys"]]
    assert len(ids) == len(set(ids))
    for journey in JOURNEYS["journeys"]:
        assert set(journey["actors"]) <= set(principals)
        assert journey["slice"] in {f"F{n:02d}" for n in range(15)}
        assert journey["steps"] and journey["expect"]


def test_presets_do_not_combine_unrelated_authority():
    for role in JOURNEYS["roles"]:
        granted = set(role["capabilities"])
        if role.get("service"):
            assert granted == {"worker.claim"}
        else:
            assert "worker.claim" not in granted
        # Fleet administration never implies source, budget writes or submission.
        if "fleet.admin" in granted:
            assert not granted & {"artifact.source.read", "budget.write", "scan.submit"}
