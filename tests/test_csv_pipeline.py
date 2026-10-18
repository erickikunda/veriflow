import csv
import json
import re
import threading
import time
import zipfile
from collections import Counter
from pathlib import Path
from threading import Lock
from types import SimpleNamespace

import pytest
from sqlalchemy.exc import OperationalError
from test_triage import FakeAdapter, policy
from typer.testing import CliRunner

from veriflow import csv_pipeline, joern, joern_selection, models, pipeline
from veriflow.artifacts import ArtifactStore
from veriflow.cli import app
from veriflow.csv_pipeline import PipelineOptions, run_pipeline
from veriflow.domain import VeriFlowError
from veriflow.joern_claims import policy_for
from veriflow.llm_discovery import DiscoveryOptions
from veriflow.models import ModelConfig, RateLimited
from veriflow.persistence import DiscoveryCall, ScanAttempt, Store, TriageCall
from veriflow.pipeline_summary import render_html, render_markdown, repository_summary
from veriflow.pipeline_timing import from_log

FIXTURES = Path(__file__).parent / "fixtures"
FLOW = json.loads((FIXTURES / "joern-spring-evidence/native-flow.json").read_text())


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    home = tmp_path / "tools"
    (home / "lib").mkdir(parents=True)
    (home / "lib" / f"io.joern.joern-cli-{joern.VERSION}.jar").touch()
    flows = {"doc": FLOW}

    builds, hooks = [], {}

    def fake(command, root, name, timeout):
        if name == "prepare":
            # Like a real frontend, write the CPG named by --output.
            builds.append(command)
            Path(command[command.index("--output") + 1]).write_bytes(b"synthetic cpg")
        if name == "analyze":
            if "analyze" in hooks:
                hooks["analyze"](root)
            # Emit the rule of the query that runs, so every profile's output decodes.
            query = (root / "query.sc").read_text()
            rule = re.search(r'"rule_id" -> "([^"]+)"', query)
            doc = {**flows["doc"], **({"rule_id": rule.group(1)} if rule else {})}
            (root / "flows.json").write_text(json.dumps(doc))

    monkeypatch.setattr(joern, "stage", fake)
    # One Java profile keeps the synthetic native document matched to its decoder.
    monkeypatch.setitem(joern_selection.PROFILES, "java", (None,))

    def archive(name="source.zip", files=None):
        path = inputs / name
        if path.exists() and files is None:
            # Rewriting changes ZIP timestamps, which the resume check rightly reports.
            return path
        with zipfile.ZipFile(path, "w") as out:
            for item in (FIXTURES / "joern-java/vulnerable").glob("*.java"):
                out.writestr(item.name, item.read_text())
            for key, text in (files or {}).items():
                out.writestr(key, text)
        return path

    def manifest(rows):
        path = tmp_path / "repos.csv"
        with path.open("w", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        return path

    def row(path, repo_id="example"):
        return {
            "repo_id": repo_id,
            "source_type": "pvc",
            "source_uri": str(path),
            "owner": "tests",
            "classification": "synthetic",
        }

    return SimpleNamespace(
        inputs=inputs,
        home=home,
        flows=flows,
        builds=builds,
        hooks=hooks,
        archive=archive,
        manifest=manifest,
        row=row,
        output=tmp_path / "out",
    )


def options(ws, adapter=None, **changes):
    return PipelineOptions(
        config=policy(), adapter=adapter or FakeAdapter(), joern_home=ws.home, **changes
    )


def run(store, ws, opts, rows=None, echo=None):
    rows = rows or [ws.row(ws.archive())]
    return run_pipeline(
        store, ws.manifest(rows), ws.inputs, ws.output, opts, echo or (lambda line: None)
    )


def read_summary(ws, folder="example"):
    return json.loads((ws.output / folder / "summary.json").read_text())


def step(summary, prefix):
    return [s for s in summary["steps"] if s["step"].startswith(prefix)]


def test_end_to_end_then_resume_without_new_calls(store, workspace):
    ws = workspace
    adapter = FakeAdapter()
    lines = []
    result = run(store, ws, options(ws, adapter), echo=lines.append)
    assert result["repositories"][0]["status"] == "completed"
    summary = read_summary(ws)
    candidates = summary["stats"]["candidates"]
    assert candidates >= 1 and adapter.calls == candidates
    assert summary["stats"]["triaged"] == candidates
    assert summary["profiles"][0]["review_policy"] == "joern-spring-review-v1"
    assert summary["verified_finding_count"] is None
    assert step(summary, "import")[0]["action"] == "imported"
    folder = ws.output / "example" / "java-default"
    for name in (*csv_pipeline.REPORT_FILES, "scan-report.md", "results.sarif"):
        assert (folder / name).is_file(), name
    for name in ("triage-ledger.json", "steps.log", "summary.md", "summary.html", "intake.csv"):
        assert (ws.output / "example" / name).is_file(), name
    for name in ("pipeline.log", "summary.json", "summary.md", "summary.html"):
        assert (ws.output / name).is_file(), name
    events = [json.loads(x) for x in (ws.output / "pipeline.log").read_text().splitlines()]
    assert {e["step"] for e in events} >= {"initialize", "import", "select", "pipeline"}
    assert any("triage java/default" in line for line in lines)
    assert {"import", "scan", "triage", "export"} <= set(summary["time_by_stage"])
    assert summary["time_by_stage"]["scan"]["steps"] == len(summary["profiles"])
    timing = summary["profiles"][0]["triage"]["timing"]
    assert set(timing) == {"bundle_seconds", "triage_call_seconds", "provider_seconds"}
    assert 0 <= timing["provider_seconds"] <= timing["triage_call_seconds"]
    whole = json.loads((ws.output / "summary.json").read_text())["time_by_stage"]
    logged = from_log((ws.output / "pipeline.log").read_text().splitlines())
    assert logged["malformed_lines"] == 0
    for stage, total in whole.items():
        assert logged["total"][stage]["steps"] == total["steps"], stage
    assert "Time by stage" in (ws.output / "example" / "summary.md").read_text()

    again = run(store, ws, options(ws, adapter))
    assert again["repositories"][0]["run_id"] == result["repositories"][0]["run_id"]
    resumed = read_summary(ws)
    assert adapter.calls == candidates
    assert step(resumed, "import")[0]["action"] == "reused"
    assert step(resumed, "scan java/default")[0]["action"] == "reused"
    assert resumed["stats"]["triaged"] == candidates


def many_candidates(ws, count):
    """Flows to distinct sink lines of an 8-line file give count candidates of one profile."""
    paths = [
        FLOW["paths"][0][:-1] + [{**FLOW["paths"][0][-1], "line": line}]
        for line in range(8, 8 - count, -1)
    ]
    ws.flows["doc"] = {**FLOW, "flow_count": len(paths), "paths": paths}


class GateAdapter(FakeAdapter):
    """Each call waits until `width` calls are in flight together, or fails after 10 s."""

    def __init__(self, width):
        super().__init__()
        self.barrier, self.lock, self.active, self.peak = threading.Barrier(width), Lock(), 0, 0

    def invoke(self, body):
        with self.lock:
            self.calls += 1
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            self.barrier.wait(timeout=10)
            return self.reply
        finally:
            with self.lock:
                self.active -= 1


def test_concurrent_triage_overlaps_provider_calls(store, workspace):
    many_candidates(workspace, 3)
    adapter = GateAdapter(3)
    run(store, workspace, options(workspace, adapter, triage_concurrency=3))
    summary = read_summary(workspace)
    # A sequential run would break the barrier and store three unknown calls.
    assert adapter.peak == 3 and adapter.calls == 3
    assert summary["stats"]["without_model_answer"] == 0
    assert summary["stats"]["triaged"] == 3


def test_concurrency_does_not_change_results(tmp_path, workspace):
    outcomes = []
    for width in (1, 4):
        many_candidates(workspace, 6)
        workspace.output = tmp_path / f"out-{width}"
        own = Store(tmp_path / f"state-{width}")
        own.initialize()
        try:
            run(own, workspace, options(workspace, FakeAdapter(), triage_concurrency=width))
        finally:
            own.close()
        summary = read_summary(workspace)
        ledger = json.loads((workspace.output / "example/triage-ledger.json").read_text())
        outcomes.append(
            (
                summary["stats"]["by_triage_state"],
                sorted(
                    (f["fingerprint"], f["advisory"], f["triage_state"])
                    for f in summary["findings"]
                ),
                [(c["candidate_fingerprint"], c["state"]) for c in ledger["calls"]],
            )
        )
    assert outcomes[0] == outcomes[1] and len(outcomes[0][1]) == 6


class RateLimitedAdapter(FakeAdapter):
    def __init__(self, refusals):
        super().__init__()
        self.refusals = refusals

    def invoke(self, body):
        self.calls += 1
        if self.refusals:
            self.refusals -= 1
            raise RateLimited("Provider rate limit reached; the request was not processed")
        return self.reply


def test_rate_limited_call_is_sent_again_with_backoff(store, workspace, monkeypatch):
    waits = []
    monkeypatch.setattr(csv_pipeline, "sleep", waits.append)
    adapter = RateLimitedAdapter(2)
    run(store, workspace, options(workspace, adapter))
    assert adapter.calls == 3 and waits == [5, 10]
    assert read_summary(workspace)["stats"]["without_model_answer"] == 0


def test_rate_limit_that_persists_is_resumed_and_never_trips_the_breaker(
    store, workspace, monkeypatch
):
    monkeypatch.setattr(csv_pipeline, "sleep", lambda seconds: None)
    monkeypatch.setattr(csv_pipeline, "BREAKER_LIMIT", 1)
    adapter = RateLimitedAdapter(100)
    result = run(store, workspace, options(workspace, adapter))
    assert adapter.calls == models.RATE_LIMIT_RETRIES + 1
    assert result["provider_unavailable"] is False
    halted = read_summary(workspace)
    assert halted["stats"]["by_triage_state"] == {"rate_limited": 1}
    assert any("rate_limited: 1" in problem for problem in halted["problems"])
    ledger = json.loads((workspace.output / "example/triage-ledger.json").read_text())
    assert len(ledger["calls"]) == 1 and ledger["accounted_micro_usd"] == 0
    # Nothing was processed, so the next run sends it again without --retry-unknown.
    later = FakeAdapter()
    run(store, workspace, options(workspace, later))
    assert later.calls == 1
    assert read_summary(workspace)["stats"]["without_model_answer"] == 0


def test_breaker_stops_new_calls_while_some_are_in_flight(store, workspace):
    many_candidates(workspace, 8)
    adapter = FakeAdapter(error=OSError("provider down"))
    result = run(store, workspace, options(workspace, adapter, triage_concurrency=3))
    assert result["provider_unavailable"] is True
    # At most the breaker limit, plus the calls already started when it tripped.
    assert csv_pipeline.BREAKER_LIMIT <= adapter.calls <= csv_pipeline.BREAKER_LIMIT + 2
    triage = read_summary(workspace)["profiles"][0]["triage"]
    assert triage["status"] == "stopped" and triage["reason"] == "provider_unavailable"


def test_rows_left_running_are_marked_unknown_before_triage(store, workspace):
    run(store, workspace, options(workspace))
    with store.transaction() as session:
        call = session.query(TriageCall).one()
        call.state = "running"
    adapter = FakeAdapter()
    run(store, workspace, options(workspace, adapter, triage_concurrency=4))
    with store.transaction() as session:
        assert session.query(TriageCall).one().state == "unknown"
    assert adapter.calls == 0


def test_breaker_stays_tripped_and_counts_429_separately():
    breaker = csv_pipeline.ProviderBreaker(limit=3, rate_limit=2)
    for state in ("unknown", "rate_limited", "unknown", "unknown"):
        breaker.record(state)
    # A 429 between unknowns neither resets nor adds to the unknown count.
    assert breaker.reason == "provider_unavailable"
    breaker.record("completed")
    assert breaker.tripped and breaker.reason == "provider_unavailable"
    limited = csv_pipeline.ProviderBreaker(limit=3, rate_limit=2)
    for state in ("rate_limited", "completed", "rate_limited", "rate_limited"):
        limited.record(state)
    assert limited.reason == "provider_rate_limited"


class LateSuccess(FakeAdapter):
    """Calls 1-2 fail at once; call 3 succeeds after the breaker has tripped."""

    def __init__(self):
        super().__init__()
        self.lock = Lock()

    def invoke(self, body):
        with self.lock:
            self.calls += 1
            number = self.calls
        if number <= 2:
            raise OSError("provider down")
        time.sleep(0.3)
        return self.reply


def test_late_answer_in_flight_does_not_reopen_the_breaker(store, workspace, monkeypatch):
    monkeypatch.setattr(csv_pipeline, "BREAKER_LIMIT", 2)
    many_candidates(workspace, 8)
    second = workspace.row(workspace.archive("b.zip", {"B.java": ""}), "second")
    rows = [workspace.row(workspace.archive()), second]
    adapter = LateSuccess()
    result = run(store, workspace, options(workspace, adapter, triage_concurrency=3), rows)
    assert result["provider_unavailable"] is True
    assert result["provider_stop_reason"] == "provider_unavailable"
    assert adapter.calls == 3
    assert read_summary(workspace, "second")["profiles"][0]["triage"] == {
        "status": "not_started",
        "reason": "provider_unavailable",
    }


def test_lasting_429_stops_the_run(store, workspace, monkeypatch):
    monkeypatch.setattr(csv_pipeline, "sleep", lambda seconds: None)
    many_candidates(workspace, 8)
    adapter = RateLimitedAdapter(10_000)
    result = run(store, workspace, options(workspace, adapter, triage_concurrency=2))
    assert result["provider_stop_reason"] == "provider_rate_limited"
    assert result["provider_unavailable"] is False
    tries = models.RATE_LIMIT_RETRIES + 1
    # The stop count of calls, plus the one that was in flight when the run stopped.
    assert adapter.calls <= (csv_pipeline.RATE_LIMIT_STOP + 1) * tries
    triage = read_summary(workspace)["profiles"][0]["triage"]
    assert triage["status"] == "stopped" and triage["reason"] == "provider_rate_limited"
    run_summary = json.loads((workspace.output / "summary.json").read_text())
    assert run_summary["provider_stop_reason"] == "provider_rate_limited"


def test_429_retries_are_logged(store, workspace, monkeypatch):
    monkeypatch.setattr(csv_pipeline, "sleep", lambda seconds: None)
    run(store, workspace, options(workspace, RateLimitedAdapter(2), triage_concurrency=2))
    events = [json.loads(x) for x in (workspace.output / "pipeline.log").read_text().splitlines()]
    retries = [e for e in events if e.get("status") == "rate_limited_retry"]
    assert [(e["attempt"], e["wait_seconds"]) for e in retries] == [(1, 5), (2, 10)]


def test_metered_concurrency_defers_instead_of_stopping_early(tmp_path, workspace, monkeypatch):
    original, deferred = csv_pipeline.prepare_triage, []

    def spy(*args, **kwargs):
        result = original(*args, **kwargs)
        deferred.append(result is csv_pipeline.DEFERRED)
        return result

    monkeypatch.setattr(csv_pipeline, "prepare_triage", spy)

    def triage_run(width, budget):
        many_candidates(workspace, 3)
        workspace.output = tmp_path / f"out-{width}-{budget}"
        own = Store(tmp_path / f"state-{width}-{budget}")
        own.initialize()
        try:
            opts = options(
                workspace,
                FakeAdapter(),
                unmetered=False,
                budget_micro_usd=budget,
                triage_concurrency=width,
            )
            run(own, workspace, opts)
        finally:
            own.close()
        ledger = json.loads((workspace.output / "example/triage-ledger.json").read_text())
        return read_summary(workspace), ledger

    _, probe = triage_run(1, 10_000_000)
    reservation = max(call["reserved_micro_usd"] for call in probe["calls"])
    # Room for one reservation and the real charges, never for three reservations at once.
    budget = reservation + 1_000
    sequential, _ = triage_run(1, budget)
    assert not any(deferred)
    concurrent, ledger = triage_run(3, budget)
    assert any(deferred)
    assert sequential["stats"]["by_triage_state"] == concurrent["stats"]["by_triage_state"]
    assert "budget_exhausted" not in concurrent["stats"]["by_triage_state"]
    assert len(ledger["calls"]) == 3


class SlowerAdapter(FakeAdapter):
    def invoke(self, body):
        time.sleep(0.8)
        return self.reply


def test_deferral_wait_is_not_counted_as_local_triage_time(tmp_path, workspace):
    many_candidates(workspace, 3)
    probe_store = Store(tmp_path / "probe")
    probe_store.initialize()
    try:
        workspace.output = tmp_path / "probe-out"
        run(probe_store, workspace, options(workspace))
    finally:
        probe_store.close()
    ledger = json.loads((workspace.output / "example/triage-ledger.json").read_text())
    reservation = max(call["reserved_micro_usd"] for call in ledger["calls"])
    own = Store(tmp_path / "slow")
    own.initialize()
    try:
        workspace.output = tmp_path / "slow-out"
        opts = options(
            workspace,
            SlowerAdapter(),
            unmetered=False,
            budget_micro_usd=reservation + 1_000,
            triage_concurrency=3,
        )
        run(own, workspace, opts)
    finally:
        own.close()
    timing = read_summary(workspace)["profiles"][0]["triage"]["timing"]
    # Local work is a few transactions; counting a 0.8 s wait again would add at least 0.8 s.
    assert timing["provider_seconds"] >= 2.4
    assert timing["triage_call_seconds"] - timing["provider_seconds"] < 0.5


def test_failed_sweep_is_logged_and_triage_goes_on(store, workspace, monkeypatch):
    def broken(store_, run_id):
        raise VeriFlowError("sweep failed")

    monkeypatch.setattr(csv_pipeline, "mark_interrupted", broken)
    result = run(store, workspace, options(workspace))
    summary = read_summary(workspace)
    assert result["repositories"][0]["status"] == "completed"
    assert step(summary, "triage sweep")[0]["status"] == "failed"
    assert summary["stats"]["without_model_answer"] == 0


class SlowAdapter(FakeAdapter):
    def invoke(self, body):
        time.sleep(0.3)
        return self.reply


def test_interrupt_still_records_calls_in_flight(store, workspace, monkeypatch):
    many_candidates(workspace, 3)
    original, seen = csv_pipeline.request_key, []

    def interrupt_second(*args):
        seen.append(1)
        if len(seen) == 2:
            raise KeyboardInterrupt
        return original(*args)

    monkeypatch.setattr(csv_pipeline, "request_key", interrupt_second)
    with pytest.raises(KeyboardInterrupt):
        run(store, workspace, options(workspace, SlowAdapter(), triage_concurrency=2))
    with store.transaction() as session:
        states = [call.state for call in session.query(TriageCall)]
    assert len(states) == 1 and states != ["running"]


def test_rate_limited_discovery_is_sent_again_on_the_next_run(store, workspace, monkeypatch):
    from veriflow import llm_discovery

    monkeypatch.setattr(llm_discovery, "sleep", lambda seconds: None)
    sent = []

    def refused(config, body, limit=None, timeout=None):
        sent.append(1)
        raise RateLimited("Provider rate limit reached; the request was not processed")

    monkeypatch.setattr(llm_discovery, "invoke_live", refused)
    monkeypatch.setenv("TRACEPROOF_OPENAI_API_KEY", "test-secret")
    discovery = DiscoveryOptions(
        config=live_discovery_config(),
        replay=None,
        request_key="pipeline",
        max_excerpts=8,
        unmetered=True,
    )
    first = run(store, workspace, options(workspace, discovery=discovery, check_connectivity=False))
    assert len(sent) == models.RATE_LIMIT_RETRIES + 1
    passes = read_summary(workspace)["llm_discovery_passes"]
    assert passes[0]["state"] == "rate_limited" and first["provider_unavailable"] is False
    with store.transaction() as session:
        call = session.query(DiscoveryCall).one()
        assert (call.state, call.charged_micro_usd) == ("rate_limited", 0)
        key = call.request_key
    sent.clear()
    run(store, workspace, options(workspace, discovery=discovery, check_connectivity=False))
    with store.transaction() as session:
        keys = sorted(c.request_key for c in session.query(DiscoveryCall))
    assert len(sent) == models.RATE_LIMIT_RETRIES + 1 and keys == [key, key + ":r1"]


def live_discovery_config():
    return ModelConfig(
        provider="openai",
        model="approved-security-model",
        endpoint="https://models.example.test/v1/responses",
        allowed_endpoint_hosts=["models.example.test"],
        allowed_classifications=["synthetic"],
        allow_source_transmission=True,
        input_micro_usd_per_1k=1000,
        output_micro_usd_per_1k=2000,
    )


def test_profiles_of_a_language_share_one_cpg_build(store, workspace, monkeypatch):
    monkeypatch.setitem(joern_selection.PROFILES, "java", (None, "java-spring-file-path-v1"))
    run(store, workspace, options(workspace))
    summary = read_summary(workspace)
    assert len(summary["profiles"]) == 2 and len(workspace.builds) == 1


def test_no_share_cpg_builds_once_per_profile(store, workspace, monkeypatch):
    monkeypatch.setitem(joern_selection.PROFILES, "java", (None, "java-spring-file-path-v1"))
    run(store, workspace, options(workspace, share_cpg=False))
    assert len(workspace.builds) == 2


def test_shared_cpg_gives_the_same_gated_triage(tmp_path, workspace):
    outcomes = []
    for share in (False, True):
        workspace.output = tmp_path / f"out-{share}"
        own = Store(tmp_path / f"state-{share}")
        own.initialize()
        try:
            run(own, workspace, options(workspace, share_cpg=share))
        finally:
            own.close()
        ledger = json.loads((workspace.output / "example/triage-ledger.json").read_text())
        outcomes.append(
            [
                (
                    call["candidate_fingerprint"],
                    call["state"],
                    (call.get("review_preflight") or {}).get("status"),
                    (call.get("review_preflight") or {}).get("passed"),
                )
                for call in ledger["calls"]
            ]
        )
    assert outcomes[0] == outcomes[1] and outcomes[0]
    # The reviewed Spring gate passed its native audit against the shared copy too.
    assert outcomes[1][0][2:] == ("eligible_for_advisory", True)


TWO_JAVA = (None, "java-spring-file-path-v1")


def pipeline_outcome(tmp_path, workspace, name, **changes):
    workspace.output = tmp_path / f"out-{name}"
    own = Store(tmp_path / f"state-{name}")
    own.initialize()
    try:
        result = run(own, workspace, options(workspace, **changes))
    finally:
        own.close()
    summary = read_summary(workspace)
    ledger = json.loads((workspace.output / "example/triage-ledger.json").read_text())
    return result, summary, ledger


def test_overlap_gives_the_results_of_a_sequential_run(tmp_path, workspace, monkeypatch):
    monkeypatch.setitem(joern_selection.PROFILES, "java", TWO_JAVA)
    many_candidates(workspace, 3)
    order = []
    original_prepare = csv_pipeline.prepare_triage

    def discovery(store_, attempt_id, discovery_options):
        order.append(("discover", attempt_id))
        return {"state": "completed", "candidate_rows_created": 0, "live_model_calls": 0}

    def prepare(store_, bundle_id, *args, **kwargs):
        order.append(("triage", None))
        return original_prepare(store_, bundle_id, *args, **kwargs)

    monkeypatch.setattr(csv_pipeline, "run_hybrid_discovery", discovery)
    monkeypatch.setattr(csv_pipeline, "prepare_triage", prepare)
    found = {}
    for overlap in (False, True):
        order.clear()
        result, summary, ledger = pipeline_outcome(
            tmp_path,
            workspace,
            f"overlap-{overlap}",
            discovery=DiscoveryOptions(policy(), None, "pipeline"),
            overlap_scan_triage=overlap,
            triage_concurrency=2,
        )
        # Discovery of the anchor comes before any triage in both modes.
        assert order[0][0] == "discover" and [o for o in order if o[0] == "discover"] == [order[0]]
        found[overlap] = (
            result["repositories"][0]["status"],
            [
                (p["discovery_profile"], p["status"], p["candidate_count"])
                for p in summary["profiles"]
            ],
            summary["stats"]["by_triage_state"],
            sorted(
                (f["discovery_profile"], f["fingerprint"], f["triage_state"])
                for f in summary["findings"]
            ),
            [(p["language"], p["state"]) for p in summary["llm_discovery_passes"]],
            [(c["candidate_fingerprint"], c["state"]) for c in ledger["calls"]],
        )
    assert found[False] == found[True]
    assert [p[1] for p in found[True][1]] == ["scanned", "scanned"]
    assert len(found[True][3]) == 6


def two_language_stages(store, tmp_path, monkeypatch, fail_at=None):
    """Stub scan, discovery and triage of a java + python plan; returns the order of events."""
    events = []

    def scan_one(store_, run_id, language, profile, options_, log, profiles, previous):
        if (language, profile) == fail_at:
            raise OperationalError("select", {}, Exception("disk I/O error"))
        entry = {
            "language": language,
            "discovery_profile": profile or "default",
            "attempt_id": f"{language}-{profile}",
            "analysis_status": "completed",
            "status": "scanned",
            "candidate_count": 1,
        }
        profiles.append(entry)
        return entry

    def discover_language(store_, language, anchor, options_, log, breaker, digest):
        events.append(("discover", language))
        return {"language": language, "state": "completed"}

    def triage_profile(store_, run_id, entry, options_, adapter, log, breaker, stopped):
        events.append(("triage", entry["language"]))
        return stopped, {"completed": 1}

    monkeypatch.setattr(csv_pipeline, "scan_one", scan_one)
    monkeypatch.setattr(csv_pipeline, "discover_language", discover_language)
    monkeypatch.setattr(csv_pipeline, "triage_profile", triage_profile)
    opts = PipelineOptions(
        config=policy(),
        adapter=FakeAdapter(),
        joern_home=tmp_path,
        discovery=DiscoveryOptions(policy(), None, "pipeline"),
    )
    tmp_path.joinpath("out").mkdir()
    log = csv_pipeline.PipelineLog(tmp_path / "out", lambda line: None)
    plan = [("java", None), ("java", "b"), ("python", None)]
    return events, opts, log, plan


def test_overlap_discovers_a_later_language_after_earlier_triage(store, tmp_path, monkeypatch):
    # A known difference: with several languages, budget and request use comes in another order.
    events, opts, log, plan = two_language_stages(store, tmp_path, monkeypatch)
    state = {"profiles": []}
    breaker = csv_pipeline.ProviderBreaker()
    csv_pipeline.scan_and_triage(store, "run", plan, ["java", "python"], opts, log, state, breaker)
    assert events == [
        ("discover", "java"),
        ("triage", "java"),
        ("triage", "java"),
        ("discover", "python"),
        ("triage", "python"),
    ]
    events.clear()
    profiles = []
    csv_pipeline.scan_profiles(store, "run", plan, opts, log, profiles)
    csv_pipeline.discover(store, ["java", "python"], profiles, opts, log, [], breaker)
    csv_pipeline.triage_profiles(store, "run", profiles, opts, log, breaker)
    assert events == [
        ("discover", "java"),
        ("discover", "python"),
        ("triage", "java"),
        ("triage", "java"),
        ("triage", "python"),
    ]


def test_scan_failure_names_the_languages_it_did_not_reach(store, tmp_path, monkeypatch):
    events, opts, log, plan = two_language_stages(
        store, tmp_path, monkeypatch, fail_at=("python", None)
    )
    state = {"profiles": []}
    with pytest.raises(OperationalError):
        csv_pipeline.scan_and_triage(
            store,
            "run",
            plan,
            ["java", "python", "go"],
            opts,
            log,
            state,
            csv_pipeline.ProviderBreaker(),
        )
    # go is detected but has no profile in this plan, so the scan reached all of them.
    assert [(p["language"], p["state"]) for p in state["discovery"]] == [
        ("java", "completed"),
        ("python", "scan_failed"),
        ("go", "completed"),
    ]


def test_interrupt_kills_the_running_joern_stage(store, tmp_path, monkeypatch):
    events, opts, log, plan = two_language_stages(store, tmp_path, monkeypatch)
    stopped = []

    def interrupted(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(csv_pipeline, "triage_profile", interrupted)
    monkeypatch.setattr(joern, "stop_running", lambda: stopped.append(True))
    with pytest.raises(KeyboardInterrupt):
        csv_pipeline.scan_and_triage(
            store,
            "run",
            plan,
            ["java"],
            opts,
            log,
            {"profiles": []},
            csv_pipeline.ProviderBreaker(),
        )
    assert stopped == [True]


def test_triage_runs_while_the_next_profile_is_scanned(store, workspace, monkeypatch):
    monkeypatch.setitem(joern_selection.PROFILES, "java", TWO_JAVA)
    triaged, analyses = threading.Event(), []

    class Signalling(FakeAdapter):
        def invoke(self, body):
            triaged.set()
            return self.reply

    def second_waits_for_triage(root):
        analyses.append(root)
        if len(analyses) == 2:
            # Only an overlapped run triages profile 1 while profile 2 is still in analyze.
            analyses.append(triaged.wait(10))

    workspace.hooks["analyze"] = second_waits_for_triage
    run(store, workspace, options(workspace, Signalling(), overlap_scan_triage=True))
    assert analyses[2] is True
    summary = read_summary(workspace)
    assert summary["stats"]["without_model_answer"] == 0
    assert [p["triage"]["status"] for p in summary["profiles"]] == ["completed", "completed"]


def test_sequential_run_does_not_overlap(store, workspace, monkeypatch):
    monkeypatch.setitem(joern_selection.PROFILES, "java", TWO_JAVA)
    triaged, analyses = threading.Event(), []

    class Signalling(FakeAdapter):
        def invoke(self, body):
            triaged.set()
            return self.reply

    workspace.hooks["analyze"] = lambda root: analyses.append(triaged.is_set())
    run(store, workspace, options(workspace, Signalling()))
    assert analyses == [False, False]


def test_scan_thread_failure_fails_the_repository_after_triaging_what_is_ready(
    store, workspace, monkeypatch
):
    monkeypatch.setitem(joern_selection.PROFILES, "java", TWO_JAVA)
    original, seen = csv_pipeline.scan_one, []

    def second_breaks(*args, **kwargs):
        seen.append(1)
        if len(seen) == 2:
            raise OperationalError("select", {}, Exception("disk I/O error"))
        return original(*args, **kwargs)

    monkeypatch.setattr(csv_pipeline, "scan_one", second_breaks)
    adapter = FakeAdapter()
    result = run(store, workspace, options(workspace, adapter, overlap_scan_triage=True))
    summary = read_summary(workspace)
    assert result["repositories"][0]["status"] == "failed"
    assert "OperationalError" in summary["failure"]["error"]
    assert adapter.calls == 1 and summary["profiles"][0]["triage"]["status"] == "completed"


def test_triage_failure_stops_further_scans(store, workspace, monkeypatch):
    monkeypatch.setitem(joern_selection.PROFILES, "java", (*TWO_JAVA, "java-spring-url-stream-v1"))
    stopped = threading.Event()

    def broken(*args, **kwargs):
        raise RuntimeError("triage crashed")

    def first_analysis_waits(root):
        # Hold the first scan until triage has failed, so the stop is seen in time.
        stopped.wait(0.5)

    workspace.hooks["analyze"] = first_analysis_waits
    monkeypatch.setattr(csv_pipeline, "triage_profile", broken)
    result = run(store, workspace, options(workspace, overlap_scan_triage=True))
    stopped.set()
    summary = read_summary(workspace)
    assert result["repositories"][0]["status"] == "failed"
    assert len(summary["profiles"]) < 3
    assert not [t for t in threading.enumerate() if t.name == "scan"]


def test_triage_verifies_the_snapshot_per_profile_not_per_candidate(store, workspace, monkeypatch):
    verifies, bundles = [], []
    original_verify, original_bundle = ArtifactStore.verify, csv_pipeline.build_bundle
    original_triage = csv_pipeline.triage_profiles

    def counting(self, snapshot_id):
        verifies.append(snapshot_id)
        return original_verify(self, snapshot_id)

    def bundle(*args, **kwargs):
        before = len(verifies)
        try:
            return original_bundle(*args, **kwargs)
        finally:
            bundles.append(len(verifies) - before)

    during = {}

    def triage(*args, **kwargs):
        before = len(verifies)
        try:
            return original_triage(*args, **kwargs)
        finally:
            during["verifies"] = len(verifies) - before

    monkeypatch.setattr(ArtifactStore, "verify", counting)
    monkeypatch.setattr(csv_pipeline, "build_bundle", bundle)
    monkeypatch.setattr(csv_pipeline, "triage_profiles", triage)
    many_candidates(workspace, 3)
    adapter = FakeAdapter()
    run(store, workspace, options(workspace, adapter))
    assert read_summary(workspace)["profiles"][0]["triage"]["status"] == "completed"
    # The first bundle makes the scope's full check; later bundles reuse it.
    assert bundles == [1, 0, 0]
    assert during["verifies"] == 2 and adapter.calls == len(bundles)


def test_snapshot_change_during_triage_fails_that_profile(store, workspace, monkeypatch):
    original = csv_pipeline.build_bundle

    def bundle(store_, attempt_id, fingerprint, envelope):
        result = original(store_, attempt_id, fingerprint, envelope)
        with store_.transaction() as session:
            snapshot_id = session.get(ScanAttempt, attempt_id).report["snapshot_id"]
        tree = ArtifactStore(store_.root).path(snapshot_id) / "tree"
        target = next(path for path in sorted(tree.rglob("*")) if path.is_file())
        target.chmod(0o600)
        target.write_bytes(target.read_bytes() + b"\n")
        return result

    monkeypatch.setattr(csv_pipeline, "build_bundle", bundle)
    run(store, workspace, options(workspace))
    summary = read_summary(workspace)
    triage = summary["profiles"][0]["triage"]
    assert triage["status"] == "failed" and "digest mismatch" in triage["error"]
    assert summary["status"] == "partial"


def test_budget_stop_resumes_triage_when_run_unmetered(store, workspace):
    ws = workspace
    first = run(store, ws, options(ws, FakeAdapter(), unmetered=False, budget_micro_usd=0))
    halted = read_summary(ws)
    assert first["repositories"][0]["status"] == "partial"
    assert halted["stats"]["by_triage_state"] == {"budget_exhausted": 1}
    assert any("no model answer" in problem for problem in halted["problems"])
    adapter = FakeAdapter()
    run(store, ws, options(ws, adapter))
    assert adapter.calls == 1
    assert "budget_exhausted" not in read_summary(ws)["stats"]["by_triage_state"]
    with pytest.raises(VeriFlowError, match="metered run requires"):
        run(store, ws, options(ws, adapter, unmetered=False))


def test_empty_profile_rescanned_only_with_flag(store, workspace):
    ws = workspace
    ws.flows["doc"] = {**FLOW, "paths": [], "flow_count": 0}
    run(store, ws, options(ws))
    assert read_summary(ws)["stats"]["candidates"] == 0
    run(store, ws, options(ws))
    assert step(read_summary(ws), "scan java/default")[0]["action"] == "reused"
    ws.flows["doc"] = FLOW
    run(store, ws, options(ws, rescan_empty=True))
    rescanned = read_summary(ws)
    assert step(rescanned, "scan java/default")[0]["reason"] == "empty_rescan_requested"
    assert rescanned["stats"]["candidates"] >= 1


def test_changed_archive_requires_reimport(store, workspace):
    ws = workspace
    rows = [ws.row(ws.archive())]
    first = run(store, ws, options(ws), rows)
    ws.archive(files={"Extra.java": "class Extra {}\n"})
    blocked = run(store, ws, options(ws), rows)
    assert blocked["status"] == "failed"
    assert "--reimport" in blocked["repositories"][0]["failure"]["error"]
    again = run(store, ws, options(ws, reimport=True), rows)
    assert again["repositories"][0]["status"] == "completed"
    assert again["repositories"][0]["run_id"] != first["repositories"][0]["run_id"]


def test_failed_repository_does_not_stop_the_next(store, workspace):
    ws = workspace
    good = ws.archive()
    rows = [ws.row(ws.inputs / "missing.zip", "broken"), ws.row(good, "example")]
    result = run(store, ws, options(ws), rows)
    assert [r["status"] for r in result["repositories"]] == ["failed", "completed"]
    assert result["status"] == "failed"
    broken = read_summary(ws, "broken")
    assert broken["failure"]["step"] == "import" and broken["status"] == "failed"
    run_summary = json.loads((ws.output / "summary.json").read_text())
    assert run_summary["repository_statuses"] == {"failed": 1, "completed": 1}


def test_disallowed_classification_fails_that_row_only(store, workspace):
    ws = workspace
    row = ws.row(ws.archive()) | {"classification": "restricted"}
    result = run(store, ws, options(ws), [row])
    assert "allowed_classifications" in result["repositories"][0]["failure"]["error"]


def test_llm_discovery_only_with_flag(store, workspace, monkeypatch):
    ws = workspace
    calls = []

    def fake(store, attempt_id, discovery):
        calls.append((attempt_id, discovery.request_key))
        return {"state": "completed", "candidate_rows_created": 0, "live_model_calls": 0}

    monkeypatch.setattr(csv_pipeline, "run_hybrid_discovery", fake)
    run(store, ws, options(ws))
    assert calls == []
    discovery = DiscoveryOptions(policy(), None, "pipeline")
    run(store, ws, options(ws, discovery=discovery))
    summary = read_summary(ws)
    assert len(calls) == 1 and calls[0][1].startswith(f"pipeline-discovery:{calls[0][0]}:")
    assert summary["llm_discovery_passes"][0]["state"] == "completed"
    assert summary["llm_discovery"] is True


def test_preflight_rejects_live_config_without_transmission(store, workspace):
    ws = workspace
    live = ModelConfig(
        provider="openai",
        model="m",
        endpoint="https://api.openai.com/v1/responses",
        allowed_endpoint_hosts=["api.openai.com"],
        input_micro_usd_per_1k=1,
        output_micro_usd_per_1k=1,
    )
    with pytest.raises(VeriFlowError, match="disables live source transmission"):
        run(store, ws, PipelineOptions(config=live, adapter=None, joern_home=ws.home))
    with pytest.raises(VeriFlowError, match="Joern home"):
        run(store, ws, PipelineOptions(config=policy(), adapter=None, joern_home=ws.inputs / "x"))


def test_policy_for_maps_only_reviewed_profiles():
    assert policy_for("java", None) == "joern-spring-review-v1"
    assert policy_for("python", "python-flask-system-v1") == "joern-flask-review-v1"
    assert policy_for("python", "python-flask-sql-v1") is None
    assert policy_for("kotlin", None) is None


def test_selected_discovery_runs_per_language(monkeypatch):
    from veriflow import llm_discovery

    seen = []

    def fake(store, attempt_id, options):
        seen.append((attempt_id, options.request_key))
        return {"state": "completed", "provider_invocations": 1, "live_model_calls": 0}

    monkeypatch.setattr(llm_discovery, "run_hybrid_discovery", fake)
    monkeypatch.setattr(
        pipeline,
        "publish_report",
        lambda store, repo, run, attempt: {"report_id": f"r-{attempt}", "candidate_count": 3},
    )
    result = {
        "repo_id": "repo",
        "detected_languages": ["go", "java", "kotlin", "python"],
        "items": [
            {"language": "java", "attempt_id": "j0", "analysis_status": "failed"},
            {
                "language": "java",
                "attempt_id": "j1",
                "analysis_status": "partial",
                "discovery_profile": "java-spring-file-path-v1",
                "report_id": "old",
            },
            {"language": "go", "status": "scope_error", "report_id": None},
            {"language": "kotlin", "status": "unsupported_language", "report_id": None},
        ],
        "model_calls": 0,
    }
    options = DiscoveryOptions(policy(), None, "key")
    merged = pipeline._selected_discovery(None, "run", result, options)
    assert seen == [("j1", "key:java")]
    states = {p["language"]: p["state"] for p in merged["llm_discovery"]["passes"]}
    assert states == {
        "go": "skipped_deterministic_incomplete",
        "java": "completed",
        "kotlin": "unsupported_language",
    }
    assert merged["report_ids"] == ["r-j1"] and merged["model_calls"] == 1
    assert merged["hybrid_status"] == "partial"


def test_summary_escapes_report_values():
    state = {
        "repo_id": "repo",
        "row_number": 2,
        "run_id": "run",
        "snapshot_id": "snap",
        "detected_languages": ["python"],
        "profiles": [
            {
                "language": "python",
                "discovery_profile": "python-flask-sql-v1",
                "review_policy": None,
                "status": "scanned",
                "candidate_count": 1,
                "report": {
                    "report_id": "r" * 64,
                    "candidates": [
                        {
                            "latest_advisory": "needs_review",
                            "triage_history": [{"state": "completed", "evidence_degraded": []}],
                            "rule_id": "<script>alert(1)</script>",
                            "path": "a|b.py",
                            "line": 3,
                            "fingerprint": "f" * 64,
                        }
                    ],
                },
            }
        ],
        "steps": [],
    }
    opts = SimpleNamespace(
        config=policy(), unmetered=True, allow_degraded_evidence=True, discovery=None
    )
    summary = repository_summary(state, opts)
    assert summary["status"] == "completed" and summary["stats"]["ungated_candidates"] == 1
    assert any("no reviewed evidence gate" in gap for gap in summary["coverage_gaps"])
    assert "<script>" not in render_html(summary)
    assert "<script>" not in render_markdown(summary)


def test_cli_defaults(monkeypatch, tmp_path):
    received = {}

    def fake(store, manifest, input_root, output, opts, echo=None):
        received.update(output=output, options=opts)
        return {"status": "partial", "repositories": []}

    monkeypatch.setattr(csv_pipeline, "run_pipeline", fake)
    config = tmp_path / "advisory.json"
    config.write_text(json.dumps({"provider": "replay", "model": "fixture"}))
    replay = tmp_path / "replay.json"
    replay.write_text("{}")
    base = [
        "--state-dir",
        str(tmp_path / "state"),
        "run-pipeline-from-csv",
        str(tmp_path / "repos.csv"),
        "--input-root",
        str(tmp_path),
        "--advisory-config",
        str(config),
        "--joern-home",
        str(tmp_path),
        "--replay",
        str(replay),
    ]
    result = CliRunner().invoke(app, base)
    assert result.exit_code == 0, result.output
    opts = received["options"]
    assert opts.unmetered and opts.allow_degraded_evidence and opts.discovery is None
    assert not opts.rescan_empty and not opts.reimport and opts.triage_concurrency == 1
    assert opts.share_cpg and opts.joern_heap_mb == 2048 and not opts.overlap_scan_triage
    result = CliRunner().invoke(app, base + ["--overlap-scan-triage"])
    assert result.exit_code == 0 and received["options"].overlap_scan_triage
    result = CliRunner().invoke(app, base + ["--no-share-cpg", "--joern-heap-mb", "6144"])
    assert result.exit_code == 0
    assert not received["options"].share_cpg and received["options"].joern_heap_mb == 6144
    for value in ("1023", "262145"):
        assert CliRunner().invoke(app, base + ["--joern-heap-mb", value]).exit_code == 2
    assert received["output"].parent == Path("work/pipeline")
    result = CliRunner().invoke(app, base + ["--triage-concurrency", "8"])
    assert result.exit_code == 0 and received["options"].triage_concurrency == 8
    for value in ("0", "33"):
        assert CliRunner().invoke(app, base + ["--triage-concurrency", value]).exit_code == 2
    result = CliRunner().invoke(
        app,
        base
        + [
            "--llm-discovery",
            "--llm-discovery-replay",
            str(replay),
            "--output-dir",
            str(tmp_path / "o"),
            "--no-unmetered",
        ],
    )
    assert result.exit_code == 0, result.output
    opts = received["options"]
    assert opts.discovery.config == opts.config and not opts.discovery.unmetered
    assert received["output"] == tmp_path / "o" and not opts.unmetered
    result = CliRunner().invoke(app, base + ["--budget-micro-usd", "5"])
    assert result.exit_code == 1 and "require --no-unmetered" in result.output


def test_unknown_is_retried_only_on_request(store, workspace):
    ws = workspace
    run(store, ws, options(ws, FakeAdapter(error=OSError("provider down"))))
    failed = read_summary(ws)
    assert failed["status"] == "partial"
    assert failed["stats"]["by_triage_state"] == {"unknown": 1}
    adapter = FakeAdapter()
    run(store, ws, options(ws, adapter))
    assert adapter.calls == 0
    run(store, ws, options(ws, adapter, retry_unknown=True))
    assert adapter.calls == 1
    assert "unknown" not in read_summary(ws)["stats"]["by_triage_state"]


def test_breaker_stops_provider_traffic_for_the_run(store, workspace, monkeypatch):
    ws = workspace
    monkeypatch.setattr(csv_pipeline, "BREAKER_LIMIT", 1)
    rows = [ws.row(ws.archive(), "first"), ws.row(ws.archive("b.zip", {"B.java": ""}), "second")]
    adapter = FakeAdapter(error=OSError("provider down"))
    result = run(store, ws, options(ws, adapter), rows)
    assert result["provider_unavailable"] is True and adapter.calls == 1
    second = read_summary(ws, "second")
    assert second["profiles"][0]["triage"] == {
        "status": "not_started",
        "reason": "provider_unavailable",
    }


def test_envelope_change_triages_again_without_key_conflict(store, workspace):
    from veriflow.envelope import resolve

    ws = workspace
    run(store, ws, options(ws, FakeAdapter()))
    adapter = FakeAdapter()
    run(store, ws, options(ws, adapter, envelope=resolve(None, {"max_locations": 4})))
    summary = read_summary(ws)
    assert adapter.calls == 1
    assert "operation_error" not in json.dumps(summary["profiles"])


def test_moved_state_directory_is_still_refused_before_the_gate(tmp_path, workspace):
    """Older than Slice 165: bundles refuse a SARIF path recorded under another state root."""
    import shutil

    from veriflow.envelope import resolve

    first = Store(tmp_path / "state-pod")
    first.initialize()
    try:
        run(first, workspace, options(workspace))
    finally:
        first.close()
    shutil.copytree(tmp_path / "state-pod", tmp_path / "state-host", symlinks=True)
    moved = Store(tmp_path / "state-host")
    try:
        adapter = FakeAdapter()
        envelope = resolve(None, {"max_locations": 4})
        run(moved, workspace, options(workspace, adapter, envelope=envelope))
    finally:
        moved.close()
    log = (workspace.output / "pipeline.log").read_text()
    assert adapter.calls == 0 and "Unexpected SARIF artifact path" in log


def test_whitespace_in_csv_values_still_resumes(store, workspace):
    ws = workspace
    row = {key: f" {value} " for key, value in ws.row(ws.archive()).items()}
    first = run(store, ws, options(ws), [row])
    again = run(store, ws, options(ws), [row])
    assert again["repositories"][0]["run_id"] == first["repositories"][0]["run_id"]
    assert step(read_summary(ws), "import")[0]["action"] == "reused"


def test_reordered_columns_do_not_collide_with_a_failed_import(store, workspace):
    ws = workspace
    bad = ws.row(ws.inputs / "missing.zip", "other")
    run(store, ws, options(ws), [bad])
    reordered = {key: bad[key] for key in reversed(list(bad))}
    result = run(store, ws, options(ws), [reordered])
    error = result["repositories"][0]["failure"]["error"]
    assert "Idempotency" not in error and "snapshot" in error


def test_scan_crash_keeps_profile_rows_and_continues(store, workspace, monkeypatch):
    from veriflow import joern_pipeline

    ws = workspace

    def boom(*args, **kwargs):
        raise RuntimeError("synthetic crash with /private/source/text")

    monkeypatch.setattr(joern_pipeline, "scan_run", boom)
    result = run(store, ws, options(ws))
    summary = read_summary(ws)
    assert result["repositories"][0]["status"] == "partial"
    assert summary["profiles"][0]["status"] == "scan_error"
    assert "source/text" not in json.dumps(summary)


def test_reimport_only_changed_rows_and_force_reimport_all(store, workspace):
    ws = workspace
    rows = [ws.row(ws.archive(), "first"), ws.row(ws.archive("b.zip", {"B.java": ""}), "second")]
    before = {r["repo_id"]: r["run_id"] for r in run(store, ws, options(ws), rows)["repositories"]}
    ws.archive(files={"Extra.java": "class Extra {}\n"})
    after = run(store, ws, options(ws, reimport=True), rows)["repositories"]
    assert after[0]["run_id"] != before["first"] and after[1]["run_id"] == before["second"]
    forced = run(store, ws, options(ws, force_reimport=True), rows)["repositories"]
    assert forced[1]["run_id"] != before["second"]


def test_duplicate_repo_rows_fail_without_overwriting(store, workspace):
    ws = workspace
    row = ws.row(ws.archive())
    result = run(store, ws, options(ws), [row, dict(row)])
    assert [r["status"] for r in result["repositories"]] == ["completed", "failed"]
    assert result["repositories"][1]["directory"] == "row-000003"
    assert read_summary(ws)["status"] == "completed"
    assert "Duplicate repo_id" in read_summary(ws, "row-000003")["failure"]["error"]


def test_paged_collects_every_page():
    calls = list(range(2500))

    def fetch(offset):
        return {"total": len(calls), "calls": calls[offset : offset + 1000], "offset": offset}

    assert csv_pipeline.paged(fetch, "calls")["calls"] == calls


def test_llm_candidates_use_exploratory_gate_and_ungated_can_be_skipped(monkeypatch):
    seen = []
    engines = {"det": "joern", "llm": "llm_discovery"}
    monkeypatch.setattr(csv_pipeline, "fingerprints", lambda store, attempt: ["det", "llm"])
    monkeypatch.setattr(
        csv_pipeline,
        "build_bundle",
        lambda store, attempt, fp, envelope: {"bundle_id": fp, "engine_id": engines[fp]},
    )
    monkeypatch.setattr(csv_pipeline, "request_key", lambda *args: "k")

    def fake_triage(store, bundle_id, config, adapter, key, *, review_policy, **kwargs):
        seen.append((bundle_id, review_policy))
        return {"state": "completed"}

    monkeypatch.setattr(csv_pipeline, "prepare_triage", fake_triage)
    log = csv_pipeline.PipelineLog(Path("/nonexistent"), lambda line: None)
    log.path = None
    entry = {"attempt_id": "a", "review_policy": "joern-spring-review-v1"}
    opts = PipelineOptions(config=policy(), adapter=FakeAdapter(), joern_home=Path("."))
    states = Counter()
    adapter = csv_pipeline.CountingAdapter(FakeAdapter())
    breaker = csv_pipeline.ProviderBreaker()
    csv_pipeline.triage_candidates(None, "run", entry, opts, adapter, log, "t", states, breaker)
    assert seen == [("det", "joern-spring-review-v1"), ("llm", None)]
    seen.clear()
    ungated = {**entry, "review_policy": None}
    skip = PipelineOptions(
        config=policy(), adapter=FakeAdapter(), joern_home=Path("."), ungated_triage=False
    )
    csv_pipeline.triage_candidates(None, "run", ungated, skip, adapter, log, "t", states, breaker)
    assert seen == [("llm", None)] and states["skipped_ungated"] == 1


def test_with_retry_waits_out_lock_contention(monkeypatch):
    from sqlalchemy.exc import OperationalError

    monkeypatch.setattr(csv_pipeline, "sleep", lambda seconds: None)
    log = csv_pipeline.PipelineLog(Path("/nonexistent"), lambda line: None)
    log.path = None
    errors = [
        VeriFlowError(csv_pipeline.WORKER_BUSY),
        OperationalError("BEGIN", {}, Exception("database is locked")),
    ]

    def flaky():
        if errors:
            raise errors.pop(0)
        return "done"

    assert csv_pipeline.with_retry(log, "x", flaky) == "done"
    with pytest.raises(VeriFlowError, match="different"):
        csv_pipeline.with_retry(log, "x", lambda: (_ for _ in ()).throw(VeriFlowError("different")))


def test_summary_reports_unverified_model_verdict():
    state = {
        "repo_id": "repo",
        "row_number": 2,
        "run_id": "run",
        "snapshot_id": "snap",
        "detected_languages": ["java"],
        "profiles": [
            {
                "language": "java",
                "discovery_profile": "java-spring-file-path-v1",
                "review_policy": None,
                "status": "scanned",
                "candidate_count": 2,
                "model_verdicts": {"a": "needs_review"},
                "report": {
                    "report_id": "r",
                    "candidates": [
                        {
                            "fingerprint": fp,
                            "latest_advisory": advisory,
                            "triage_history": history,
                            "rule_id": "rule",
                        }
                        for fp, advisory, history in [
                            ("a", "abstain", [{"state": "evidence_rejected"}]),
                            ("b", "not_triaged", []),
                        ]
                    ],
                },
            }
        ],
        "steps": [],
    }
    opts = SimpleNamespace(
        config=policy(), unmetered=True, allow_degraded_evidence=True, discovery=None
    )
    summary = repository_summary(state, opts)
    assert summary["findings"][0]["model_verdict"] == "needs_review"
    assert summary["stats"]["by_model_verdict"] == {"needs_review": 1, "none": 1}
    assert summary["status"] == "partial" and summary["stats"]["without_model_answer"] == 1
    assert "Model verdict (unverified)" in render_markdown(summary)
