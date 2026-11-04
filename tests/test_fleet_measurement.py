import hashlib
import json
import os
import signal
import sys
import textwrap
import threading
import time
import zipfile
from pathlib import Path

import pytest

from veriflow.domain import VeriFlowError
from veriflow.fleet import measurement
from veriflow.fleet.measurement import capacity, measure, percentile, read_manifest

EXAMPLE = Path(__file__).parents[1] / "examples" / "fleet-benchmark-manifest.json"

# Stands in for run-pipeline-from-csv: it writes the log and summary shapes the pipeline writes.
FAKE = textwrap.dedent(
    """
    import json, sys, time
    from pathlib import Path

    behaviour, output, state, intake = sys.argv[1], *map(Path, sys.argv[2:4]), sys.argv[4]
    if behaviour == "sleep":
        time.sleep(600)
    if behaviour == "crash":
        sys.exit(3)
    repo_id = open(intake).read().splitlines()[1].split(",")[0]
    warm = (state / "marker").exists()
    (state / "scans" / "cpg").mkdir(parents=True, exist_ok=True)
    (state / "scans" / "cpg" / "cpg.bin").write_bytes(b"x" * 4096)
    (state / "marker").write_text("1")
    output.mkdir(parents=True)
    (output / repo_id).mkdir()
    action = "reused" if warm else "scanned"
    steps = [
        {"step": "import", "status": "completed", "duration_seconds": 1.5},
        {"step": "scan python/default", "status": "completed", "duration_seconds": 4.0,
         "action": action},
        {"step": "scan python/flask", "status": "completed", "duration_seconds": 2.0,
         "action": action},
    ]
    events = [{"step": "import", "status": "retrying", "repo_id": repo_id}]
    events += [dict(step, repo_id=repo_id) for step in steps]
    events.append("not json")
    with (output / "pipeline.log").open("w") as log:
        for event in events:
            log.write((event if isinstance(event, str) else json.dumps(event)) + "\\n")
    summary = {
        "report_kind": "pipeline_repository_summary",
        "status": "partial",
        "detected_languages": ["python"],
        "failure": None,
        "steps": steps,
        "coverage_gaps": ["python/flask: no reviewed evidence gate"],
        "problems": [],
        "profiles": [
            {"language": "python", "discovery_profile": "default", "status": "scanned",
             "action": action, "analysis_status": "completed"},
            {"language": "python", "discovery_profile": "flask", "status": "scanned",
             "action": action, "analysis_status": "completed"},
        ],
        "stats": {"provider_calls_this_run": 0, "profiles_planned": 2, "profiles_scanned": 2,
                  "profiles_not_scanned": 0, "candidates": 3},
    }
    (output / repo_id / "summary.json").write_text(json.dumps(summary))
    """
)


@pytest.fixture
def bench(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    archive = inputs / "app.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("app/main.py", "print('synthetic')\n")
    home = tmp_path / "joern"
    home.mkdir()
    fake = tmp_path / "fake_pipeline.py"
    fake.write_text(FAKE)
    calls = []

    def argv_for(behaviour):
        def build(state, intake, input_root, output, joern_home, config, replay):
            calls.append({"config": json.loads(config.read_text()), "replay": replay})
            return [sys.executable, str(fake), behaviour, str(output), str(state), str(intake)]

        return build

    return {
        "tmp": tmp_path,
        "inputs": inputs,
        "home": home,
        "sha": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "argv_for": argv_for,
        "calls": calls,
    }


def manifest(path, repositories, corpus="fixture"):
    doc = {
        "schema_version": "1",
        "manifest_kind": "fleet_benchmark",
        "corpus": corpus,
        "repositories": repositories,
    }
    path.write_text(json.dumps(doc))
    return path


def repo(sha, repo_id="app", **changes):
    return {
        "repo_id": repo_id,
        "source": {"kind": "archive", "source_uri": "app.zip", "archive_sha256": sha},
        "languages": ["python"],
        "size_class": "small",
        "expected_profiles": ["python/default", "python/django"],
        "model_policy": "off",
        "classification": "synthetic",
        "owner": "fleet-test",
        **changes,
    }


def run(bench, repositories, behaviour="ok", **options):
    path = manifest(bench["tmp"] / "bench.json", repositories)
    return measure(
        path,
        bench["inputs"],
        bench["tmp"] / "out",
        bench["home"],
        argv_for=bench["argv_for"](behaviour),
        identify=lambda home: {"test": True},
        sample_seconds=0.05,
        **options,
    )


def test_example_manifest_is_valid():
    parsed, digest = read_manifest(EXAMPLE)
    assert parsed.corpus == "fixture"
    assert len(digest) == 64


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": "2"},
        {"manifest_kind": "other"},
        {"unexpected": True},
        {"repositories": []},
    ],
)
def test_manifest_shape_is_strict(tmp_path, change):
    doc = {"schema_version": "1", "manifest_kind": "fleet_benchmark", "corpus": "fixture"}
    doc["repositories"] = [repo("a" * 64)]
    path = tmp_path / "m.json"
    path.write_text(json.dumps({**doc, **change}))
    with pytest.raises(VeriFlowError, match="manifest is invalid"):
        read_manifest(path)


@pytest.mark.parametrize(
    "change",
    [
        {"source": {"kind": "archive", "source_uri": "/etc/app.zip", "archive_sha256": "a" * 64}},
        {"source": {"kind": "archive", "source_uri": "../app.zip", "archive_sha256": "a" * 64}},
        {"source": {"kind": "archive", "source_uri": "app.zip", "archive_sha256": "abc"}},
        {"source": {"kind": "git", "url": "http://example.test/r.git", "commit": "a" * 40}},
        {"source": {"kind": "git", "url": "https://u:p@example.test/r", "commit": "a" * 40}},
        {"source": {"kind": "git", "url": "https://example.test/r.git", "commit": "main"}},
        {"model_policy": "unmetered"},
        {"size_class": "huge"},
        {"repo_id": "../escape"},
        {"expected_profiles": ["python"]},
        {"languages": "python"},
    ],
)
def test_repository_fields_are_validated(tmp_path, change):
    path = manifest(tmp_path / "m.json", [repo("a" * 64, **change)])
    with pytest.raises(VeriFlowError, match="manifest is invalid"):
        read_manifest(path)


def test_invalid_values_are_not_echoed(tmp_path):
    secret = "ghp_" + "S" * 36
    change = {"source": {"kind": "git", "url": f"https://{secret}@host/r", "commit": "a" * 40}}
    path = manifest(tmp_path / "m.json", [repo("a" * 64, **change)])
    with pytest.raises(VeriFlowError) as caught:
        read_manifest(path)
    assert secret not in str(caught.value)


def test_duplicate_repo_ids_are_rejected_ignoring_case(tmp_path):
    path = manifest(tmp_path / "m.json", [repo("a" * 64, "App"), repo("a" * 64, "app")])
    with pytest.raises(VeriFlowError, match="manifest is invalid"):
        read_manifest(path)


def test_oversized_manifest_is_rejected(tmp_path):
    path = tmp_path / "m.json"
    path.write_bytes(b" " * (measurement.MAX_MANIFEST_BYTES + 1))
    with pytest.raises(VeriFlowError, match="exceeds 1 MiB"):
        read_manifest(path)


def test_cold_and_warm_runs_are_measured(bench):
    doc = run(bench, [repo(bench["sha"])])
    cold, warm = doc["records"]
    assert (cold["mode"], warm["mode"]) == ("cold", "warm")
    assert cold["state"] == warm["state"] == "measured"
    assert cold["exit_code"] == 0 and cold["pipeline_status"] == "partial"
    assert cold["profiles"][0] == {
        "profile": "python/default",
        "status": "scanned",
        "action": "scanned",
        "analysis_status": "completed",
        "seconds": 4.0,
    }
    assert warm["profiles"][0]["action"] == "reused"
    assert cold["expected_profiles"] == {
        "missing": ["python/django"],
        "unexpected": ["python/flask"],
    }
    assert cold["retries"] == 1
    assert cold["malformed_log_lines"] == 1
    assert cold["time_by_stage"]["scan"] == {"steps": 2, "seconds": 6.0}
    assert cold["coverage"]["coverage_gaps"] == 1
    assert cold["candidates"] == 3 and cold["provider_calls"] == 0
    assert cold["input_bytes"] > 0 and cold["output_bytes"] > 0
    assert cold["disk"]["final_cpg_bytes"] == 4096
    assert cold["disk"]["peak_state_bytes_sampled"] >= 4096
    assert cold["peak_rss_bytes_largest_process"] > 0
    assert cold["cpu_user_seconds"] >= 0
    assert "peak_temp_bytes_outside_state" in cold["unavailable"]
    written = json.loads((bench["tmp"] / "out" / "measurements.json").read_text())
    assert written["records"] == doc["records"]
    assert written["security_verdict"] == "not_adjudicated"


def test_replay_config_allows_only_the_row_classification(bench):
    run(bench, [repo(bench["sha"], classification="internal")], warm=False)
    (call,) = bench["calls"]
    assert call["config"]["provider"] == "replay"
    assert call["config"]["allowed_classifications"] == ["internal"]
    reply = json.loads(call["replay"].read_text())
    assert reply["usage"] == {"input_tokens": 0, "output_tokens": 0}


def test_no_warm_runs_only_cold(bench):
    doc = run(bench, [repo(bench["sha"])], warm=False)
    assert [r["mode"] for r in doc["records"]] == ["cold"]


def test_pinned_revision_and_inputs_are_checked_before_any_run(bench):
    doc = run(
        bench,
        [
            repo("0" * 64, "moved"),
            repo(
                bench["sha"],
                "missing",
                source={**repo(bench["sha"])["source"], "source_uri": "no.zip"},
            ),
            repo(
                bench["sha"],
                "remote",
                source={"kind": "git", "url": "https://example.test/r.git", "commit": "a" * 40},
            ),
            repo(bench["sha"], "model", model_policy="advisory"),
        ],
    )
    assert [(r["repo_id"], r["state"]) for r in doc["records"]] == [
        ("moved", "revision_mismatch"),
        ("missing", "input_missing"),
        ("remote", "not_measured"),
        ("model", "not_measured"),
    ]
    assert bench["calls"] == []
    assert doc["capacity_estimate"]["concurrent_workers"] is None


def test_symlinked_archive_outside_the_root_is_refused(bench):
    outside = bench["tmp"] / "outside.zip"
    outside.write_bytes(b"zip")
    os.symlink(outside, bench["inputs"] / "link.zip")
    source = {"kind": "archive", "source_uri": "link.zip", "archive_sha256": bench["sha"]}
    doc = run(bench, [repo(bench["sha"], source=source)])
    assert doc["records"][0]["state"] == "input_missing"


def test_failed_process_is_recorded_not_raised(bench):
    doc = run(bench, [repo(bench["sha"])], "crash", warm=False)
    (record,) = doc["records"]
    assert record["state"] == "process_failed"
    assert record["exit_code"] == 3
    assert record["pipeline_status"] is None and record["time_by_stage"] is None
    assert "pipeline_summary" in record["unavailable"]
    assert doc["capacity_estimate"]["unavailable"]


def test_timeout_interrupts_the_run(bench, monkeypatch):
    monkeypatch.setattr(measurement, "STOP_GRACE", 5)
    doc = run(bench, [repo(bench["sha"])], "sleep", warm=False, timeout_seconds=1)
    (record,) = doc["records"]
    assert record["state"] == "timed_out"
    assert record["exit_code"] != 0
    assert record["wall_seconds"] < 30


def test_existing_output_is_refused(bench):
    (bench["tmp"] / "out").mkdir()
    with pytest.raises(VeriFlowError, match="already exists"):
        run(bench, [repo(bench["sha"])])


def test_measurement_records_no_source_or_paths(bench):
    doc = run(bench, [repo(bench["sha"])])
    text = json.dumps(doc["records"])
    assert "synthetic')" not in text
    assert str(bench["tmp"]) not in text


def record(wall, status="completed", repo_id="r", mode="cold", **changes):
    return {
        "repo_id": repo_id,
        "mode": mode,
        "state": "measured",
        "exit_code": 0,
        "pipeline_status": status,
        "wall_seconds": wall,
        "cpu_user_seconds": 1.0,
        "cpu_system_seconds": 0.5,
        "peak_rss_bytes_largest_process": 100,
        "disk": {"peak_state_bytes_sampled": 10},
        "failure": None,
        "coverage": {"profiles_planned": 4, "profiles_scanned": 4, "profiles_not_scanned": 0},
        "expected_profiles": None,
        **changes,
    }


def test_capacity_is_arithmetic_on_usable_cold_runs():
    records = [record(600.0, repo_id=f"r{i}") for i in range(19)]
    records += [record(3600.0, repo_id="big"), record(5.0, "failed", "bad")]
    records.append(record(1.0, repo_id="r0", mode="warm"))
    estimate = capacity(records, "representative", 1000, (24.0, 8.0))
    assert estimate["runs_considered"] == 21 and estimate["runs_used"] == 20
    assert estimate["excluded_by_reason"] == {"pipeline_failed": 1}
    assert estimate["status_counts"] == {"completed": 20, "failed": 1}
    assert estimate["wall_seconds"]["mean"] == 750.0
    assert estimate["wall_seconds"]["p95"] == 600.0
    assert estimate["concurrent_workers"] == [
        {"deadline_hours": 24.0, "from_mean": 9, "from_p95": 7},
        {"deadline_hours": 8.0, "from_mean": 27, "from_p95": 21},
    ]
    assert any("Fewer than 50" in limit for limit in estimate["limits"])
    assert not any("Fixture corpus" in limit for limit in estimate["limits"])


def test_fixture_corpus_is_labelled():
    estimate = capacity([record(10.0)], "fixture", 1000, (24.0,))
    assert estimate["limits"][0].startswith("Fixture corpus")


def test_percentile_is_nearest_rank():
    assert percentile([5, 1, 3, 2, 4], 0.5) == 3
    assert percentile(list(range(1, 101)), 0.95) == 95
    assert percentile([7], 0.95) == 7


def test_relative_paths_reach_the_pipeline_as_absolute(bench, monkeypatch):
    monkeypatch.chdir(bench["tmp"])
    seen = []

    def build(state, intake, input_root, output, joern_home, config, replay):
        seen.extend([state, intake, input_root, output, joern_home, config, replay])
        return bench["argv_for"]("ok")(
            state, intake, input_root, output, joern_home, config, replay
        )

    path = manifest(Path("bench.json"), [repo(bench["sha"])])
    doc = measure(
        path,
        Path("inputs"),
        Path("out"),
        Path("joern"),
        warm=False,
        argv_for=build,
        identify=lambda home: {},
        sample_seconds=0.05,
    )
    assert doc["records"][0]["state"] == "measured"
    assert all(Path(item).is_absolute() for item in seen)


def test_runs_that_skipped_required_profiles_give_no_estimate():
    # Zero scanned and twelve not scanned: a fast run that did not do the work.
    unscanned = record(
        2.0,
        "partial",
        coverage={"profiles_planned": 12, "profiles_scanned": 0, "profiles_not_scanned": 12},
    )
    estimate = capacity([unscanned], "representative", 1000, (24.0,))
    assert estimate["concurrent_workers"] is None
    assert estimate["unavailable"]
    assert estimate["excluded_by_reason"] == {
        "no_profile_scanned": 1,
        "profiles_not_scanned": 1,
    }
    assert unscanned["estimate_exclusions"] == ["profiles_not_scanned", "no_profile_scanned"]
    assert estimate["incomplete_runs"]["wall_seconds"]["mean"] == 2.0


def test_incomplete_runs_are_reported_apart_from_the_estimate():
    full = record(900.0, "partial", "full")
    one_failed = record(
        30.0,
        "partial",
        "one-failed",
        coverage={"profiles_planned": 4, "profiles_scanned": 3, "profiles_not_scanned": 1},
    )
    missing = record(
        40.0, repo_id="missing", expected_profiles={"missing": ["java/default"], "unexpected": []}
    )
    estimate = capacity([full, one_failed, missing], "representative", 1000, (24.0,))
    assert estimate["runs_used"] == 1
    assert estimate["wall_seconds"]["mean"] == 900.0
    assert estimate["excluded_by_reason"] == {
        "expected_profiles_missing": 1,
        "profiles_not_scanned": 1,
    }
    assert estimate["incomplete_runs"]["wall_seconds"]["count"] == 2
    assert full["estimate_exclusions"] == []


def test_partial_status_from_ordinary_coverage_gaps_is_still_used():
    # Unsupported languages and triage gaps make a run partial without skipping scan work.
    gaps = record(
        120.0,
        "partial",
        coverage={"profiles_planned": 5, "profiles_scanned": 4, "profiles_not_scanned": 0},
    )
    estimate = capacity([gaps], "representative", 1000, (24.0,))
    assert estimate["runs_used"] == 1
    assert estimate["concurrent_workers"][0]["from_mean"] == 2


def test_failed_or_timed_out_runs_are_excluded():
    failed = record(10.0, "failed", failure={"step": "import", "error": "x"})
    timed_out = record(7200.0, state="timed_out", exit_code=-2)
    estimate = capacity([failed, timed_out], "representative", 1000, (24.0,))
    assert estimate["runs_used"] == 0
    assert estimate["excluded_by_reason"]["run_did_not_finish"] == 1
    assert estimate["excluded_by_reason"]["pipeline_failed"] == 1


INTERRUPTIBLE = textwrap.dedent(
    """
    import signal, subprocess, sys, time
    from pathlib import Path

    if sys.argv[2] == "ignore":
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    grandchild = subprocess.Popen(["sleep", "600"])
    Path(sys.argv[1]).write_text(f"{grandchild.pid}")
    time.sleep(600)
    """
)


def gone(pid, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def interrupt_when(path):
    def send():
        deadline = time.monotonic() + 30
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        os.kill(os.getpid(), signal.SIGINT)

    threading.Thread(target=send, daemon=True).start()


@pytest.mark.parametrize("behaviour", ["exit", "ignore"])
def test_operator_interrupt_stops_and_reaps_the_child(tmp_path, monkeypatch, behaviour):
    monkeypatch.setattr(measurement, "STOP_GRACE", 1)
    script, pids, watch = tmp_path / "child.py", tmp_path / "pids", tmp_path / "state"
    script.write_text(INTERRUPTIBLE)
    watch.mkdir()
    interrupt_when(pids)
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        measurement.execute(
            [sys.executable, str(script), str(pids), behaviour], tmp_path, watch, 120, 0.05
        )
    # Interrupted long before the 120 s timeout; the SIGINT-ignoring child needed SIGKILL.
    assert time.monotonic() - started < 30
    assert gone(int(pids.read_text()))
