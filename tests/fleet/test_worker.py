import io
import json
import os
import threading
import time
import zipfile
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from veriflow.fleet import backends, runner
from veriflow.fleet.artifacts import FilesystemStore
from veriflow.fleet.config import FleetConfig
from veriflow.fleet.interfaces import Authority, ExecutionHandle
from veriflow.fleet.queue import QueueService
from veriflow.fleet.worker import Worker, WorkerSettings

from .test_queue import POLICY, ROOT, Fleet, act, after_backoff, authority, expire, rejects

pytestmark = pytest.mark.postgres
CONFIG = FleetConfig.model_validate_json((ROOT / "examples/fleet-config.json").read_bytes())
RETAINED = {
    "kind": "acquisition",
    "source": {"integration_id": "integration-retained", "kind": "retained", "locator": "app.zip"},
    "max_archive_bytes": 1 << 20,
}
EXPECTED = QueueService.expected_profiles(POLICY)


def archive_bytes():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as handle:
        handle.writestr("src/App.java", "class App { void run(String q) { } }\n")
    return buffer.getvalue()


def event(log, step, status, **fields):
    with log.open("a") as handle:
        handle.write(
            json.dumps(
                {"ts": datetime.now(UTC).isoformat(), "step": step, "status": status, **fields}
            )
            + "\n"
        )


def fake_scan(workspace, release=None, code=0, failure=None):
    """What the real scan runner writes, without Joern: step events, reports and a result."""
    request = runner.RunnerRequest.model_validate_json((workspace / "request.json").read_bytes())
    output = workspace / "output"
    output.mkdir(exist_ok=True)
    log = output / "pipeline.log"
    event(log, "verify input", "started")
    event(log, "verify input", "completed")
    event(log, "select", "started")
    event(log, "select", "completed", profiles=1, detected_languages=["java"])
    event(log, "scan java/default", "started")
    if release is not None:
        release.wait(30)
    event(log, "scan java/default", "completed", candidates=1, analysis_status="partial")
    if failure is not None:
        (workspace / "failure.json").write_text(runner.failure(*failure).model_dump_json())
        return code
    report = output / "repo"
    report.mkdir()
    (report / "report.json").write_text('{"candidates": 1}')
    files = [runner.describe(report / "report.json", "report.json", "application/json", "report")]
    result = runner.RunnerResult.model_validate(
        {
            "input": request.claim.input.identity.model_dump(mode="json"),
            "root": "repo",
            "files": [f.model_dump(mode="json") for f in files],
            "expected_profiles": list(request.expected_profiles),
            "coverage": [
                {
                    "profile_id": p,
                    "outcome": "completed" if p == "java/default" else "skipped",
                    "reason_code": None if p == "java/default" else "language_not_detected",
                }
                for p in request.expected_profiles
            ],
            "local_ids": {},
            "candidates": 1,
            "summary_status": "completed",
        },
        strict=False,
    )
    (workspace / "result.json").write_text(result.model_dump_json())
    return code


class FakeBackend:
    """Runs the real runner for acquisition and a scripted scan, each on a thread."""

    name = "fake"
    qualified_for_untrusted_source = False
    joern_home = "/not-used"

    def __init__(self, scan=fake_scan):
        self.scan, self.threads, self.codes, self.stopped = scan, {}, {}, []

    def start(self, claim, workspace):
        handle = ExecutionHandle(self.name, claim.attempt.attempt_id)

        def target():
            try:
                if claim.job.stage == "acquire":
                    self.codes[handle.resource_id] = runner.run(workspace)
                else:
                    self.codes[handle.resource_id] = self.scan(workspace)
            except FileNotFoundError:
                # A stopped attempt's workspace is wiped; the real runner would be killed.
                self.codes[handle.resource_id] = -9

        thread = threading.Thread(target=target, daemon=True)
        self.threads[handle.resource_id] = thread
        thread.start()
        return handle

    def poll(self, handle):
        thread = self.threads[handle.resource_id]
        return None if thread.is_alive() else self.codes.get(handle.resource_id, 1)

    def stop(self, handle, grace_seconds):
        self.stopped.append(handle.resource_id)


class Setup:
    def __init__(self, db, tmp_path, scan=fake_scan, **settings):
        self.fleet = Fleet(db, **settings)
        self.store = FilesystemStore(tmp_path / "objects")
        self.queue = self.fleet.service()
        self.queue.artifact_root = CONFIG.artifact_backend.prefix
        retained = tmp_path / "retained"
        retained.mkdir()
        (retained / "app.zip").write_bytes(archive_bytes())
        self.workspaces = tmp_path / "workspaces"
        self.backend = FakeBackend(scan)
        self.retained = retained

    def worker(self, owner="worker-1", **changes):
        settings = WorkerSettings(
            owner=owner,
            workspace_root=self.workspaces,
            resource_classes=("standard",),
            retained_root=self.retained,
            retained_integrations=("integration-retained",),
            tick_seconds=0.05,
            progress_seconds=0.1,
        )
        for key, value in changes.items():
            settings = type(settings)(**{**settings.__dict__, key: value})
        worker = Worker(self.queue, self.store, self.backend, CONFIG, settings)
        worker.heartbeat_seconds = 0.2
        return worker

    def count(self, table, where="true", **params):
        return self.fleet.query(f"SELECT count(*) FROM fleet.{table} WHERE {where}", **params)[0][0]


@pytest.fixture
def setup(fleet_db, tmp_path):
    return Setup(fleet_db, tmp_path)


def test_worker_acquires_scans_and_publishes(setup):
    scan_id, _ = setup.fleet.scan(input_document=RETAINED)
    worker = setup.worker()
    assert worker.run_once() == "succeeded"  # acquisition with the real runner
    scan = setup.fleet.scan_row(scan_id)
    assert scan.input_identity["kind"] == "archive"
    assert scan.expected_profiles == EXPECTED
    assert worker.run_once() == "succeeded"  # repository scan
    assert worker.run_once() is None
    projection = setup.fleet.query(
        "SELECT * FROM fleet.result_projections WHERE stage = 'repository_scan'"
    )[0]
    assert projection.coverage["completed"] == 1
    assert projection.coverage["skipped"] == len(EXPECTED) - 1
    milestones = setup.fleet.query(
        "SELECT phase, state, language, profile FROM fleet.attempt_milestones "
        "WHERE scan_id = :s ORDER BY received_at, sequence",
        s=scan_id,
    )
    assert ("scan", "running", "java", "default") in [tuple(m) for m in milestones]
    assert ("scan", "completed", "java", "default") in [tuple(m) for m in milestones]
    chunks = setup.fleet.query("SELECT * FROM fleet.log_chunks")
    assert chunks and all(c.entries >= 1 for c in chunks)
    lines = b"".join(
        setup.store.read(chunks[-1].object_key, setup.store.stat(chunks[-1].object_key).version)
    )
    entries = [json.loads(line) for line in lines.splitlines()]
    assert {"cursor", "phase", "severity", "message", "truncated"} <= set(entries[0])
    assert not list(setup.workspaces.iterdir())  # scratch wiped after publication
    report = setup.fleet.query("SELECT * FROM fleet.artifacts WHERE path = 'report.json'")[0]
    assert report.access == "report"


def test_unknown_integration_is_a_final_input_rejection(setup):
    document = json.loads(json.dumps(RETAINED))
    document["source"]["integration_id"] = "integration-other"
    _, job_id = setup.fleet.scan(input_document=document)
    assert setup.worker().run_once() == "input_rejected"
    assert setup.fleet.job(job_id).state == "failed"


def test_runner_failure_is_reported_with_its_category(fleet_db, tmp_path):
    setup = Setup(
        fleet_db, tmp_path, scan=lambda ws: fake_scan(ws, code=3, failure=("tool_failed", "x_y"))
    )
    setup.fleet.scan(input_document=RETAINED)
    worker = setup.worker()
    worker.run_once()
    assert worker.run_once() == "tool_failed"
    row = setup.fleet.query("SELECT * FROM fleet.attempts WHERE failure_category = 'tool_failed'")
    assert len(row) == 1


def run_in_thread(worker):
    box = {}
    thread = threading.Thread(target=lambda: box.setdefault("outcome", worker.run_once()))
    thread.start()
    return thread, box


def wait_until(condition, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return False


def test_lost_lease_stops_the_runner_and_publishes_nothing(fleet_db, tmp_path):
    release = threading.Event()
    setup = Setup(fleet_db, tmp_path, scan=lambda ws: fake_scan(ws, release=release))
    setup.fleet.scan(input_document=RETAINED)
    worker = setup.worker()
    worker.run_once()
    thread, box = run_in_thread(worker)
    assert wait_until(lambda: setup.count("progress_snapshots", "phase = 'scan'") == 1)
    expire(setup.fleet)  # database time passes the lease; the next heartbeat is refused
    thread.join(10)
    release.set()
    assert box["outcome"] == "lost"
    assert setup.backend.stopped
    assert setup.count("results", "true") == 1  # only the acquisition


def test_cancel_stops_the_runner_and_closes_the_attempt(fleet_db, tmp_path):
    release = threading.Event()
    setup = Setup(fleet_db, tmp_path, scan=lambda ws: fake_scan(ws, release=release))
    scan_id, _ = setup.fleet.scan(input_document=RETAINED)
    worker = setup.worker()
    worker.run_once()
    thread, box = run_in_thread(worker)
    assert wait_until(lambda: setup.count("progress_snapshots", "phase = 'scan'") == 1)
    act(setup.fleet, scan_id, "cancel", version=setup.fleet.scan_row(scan_id).control_version)
    thread.join(10)
    release.set()
    assert box["outcome"] == "cancelled"
    assert setup.count("attempts", "finished_at IS NULL") == 0


def test_heartbeats_continue_while_the_runner_is_silent(fleet_db, tmp_path):
    release = threading.Event()
    setup = Setup(fleet_db, tmp_path, scan=lambda ws: fake_scan(ws, release=release))
    setup.fleet.scan(input_document=RETAINED)
    worker = setup.worker()
    worker.run_once()
    thread, box = run_in_thread(worker)
    assert wait_until(lambda: setup.count("progress_snapshots", "phase = 'scan'") == 1)
    beat_sql = (
        "SELECT coalesce(max(last_heartbeat_at), timestamptz '2000-01-01') FROM fleet.attempts"
    )
    first = setup.fleet.query(beat_sql)[0][0]
    assert wait_until(lambda: setup.fleet.query(beat_sql)[0][0] > first)
    progress = setup.fleet.query("SELECT last_progress_at FROM fleet.progress_snapshots")[0][0]
    beat = setup.fleet.query("SELECT max(last_heartbeat_at) FROM fleet.attempts")[0][0]
    assert beat > progress  # liveness and progress are separate times
    release.set()
    thread.join(10)
    assert box["outcome"] == "succeeded"


def test_deadline_stops_and_fails_the_attempt(fleet_db, tmp_path):
    release = threading.Event()
    setup = Setup(fleet_db, tmp_path, scan=lambda ws: fake_scan(ws, release=release))
    setup.fleet.scan(input_document=RETAINED)
    worker = setup.worker()
    worker.run_once()
    offset = {"seconds": 0}
    worker.clock = lambda: time.monotonic() + offset["seconds"]
    thread, box = run_in_thread(worker)
    assert wait_until(lambda: setup.count("progress_snapshots", "phase = 'scan'") == 1)
    offset["seconds"] = POLICY["deadlines"]["overall_deadline_seconds"] + 1
    thread.join(10)
    release.set()
    assert box["outcome"] == "deadline_exceeded"
    assert setup.backend.stopped


def test_drain_stops_claims_and_abandons_after_grace(fleet_db, tmp_path):
    release = threading.Event()
    setup = Setup(fleet_db, tmp_path, scan=lambda ws: fake_scan(ws, release=release))
    setup.fleet.scan(input_document=RETAINED)
    worker = setup.worker(drain_grace_seconds=0)
    worker.run_once()
    thread, box = run_in_thread(worker)
    assert wait_until(lambda: setup.count("progress_snapshots", "phase = 'scan'") == 1)
    worker.drain()
    thread.join(10)
    release.set()
    assert box["outcome"] == "internal"
    assert worker.run_once() is None
    job = setup.fleet.query("SELECT state FROM fleet.jobs WHERE stage = 'repository_scan'")[0]
    assert job.state == "retry_wait"


def test_a_job_abandoned_by_a_dead_worker_is_finished_by_another(setup):
    setup.fleet.scan(input_document=RETAINED)
    setup.worker().run_once()
    dead = setup.queue.claim("worker-dead", [], ["standard"])  # then the process dies
    expire(setup.fleet)
    assert setup.queue.reconcile() == {"expired_leases_closed": 1}
    after_backoff(setup.fleet)
    assert setup.worker("worker-2").run_once() == "succeeded"
    accepted = setup.fleet.query(
        "SELECT a.owner, a.generation FROM fleet.results r JOIN fleet.attempts a "
        "ON a.attempt_id = r.attempt_id WHERE r.job_id = :j",
        j=dead.job.job_id,
    )
    assert [tuple(row) for row in accepted] == [("worker-2", 2)]


# Progress rules


def update(claim, sequence, **changes):
    document = {
        "scan_id": claim.job.scan_id,
        "job_id": claim.job.job_id,
        "attempt_id": claim.attempt.attempt_id,
        "generation": claim.attempt.generation,
        "execution_epoch": claim.attempt.execution_epoch,
        "sequence": sequence,
        "phase": "scan",
        "language": "java",
        "profile": "default",
        "state": "running",
        "observed_at": datetime.now(UTC).isoformat(),
    }
    return document | changes


def test_progress_accepts_increasing_sequences_and_never_regresses(setup):
    setup.fleet.scan()
    claim = setup.queue.claim("worker-1", [], ["standard"])
    a = authority(claim)
    second = update(claim, 2, state="completed")
    first = setup.queue.progress(a, [update(claim, 1), second])
    assert (first.accepted, first.duplicates, first.rejected) == (2, 0, 0)
    again = setup.queue.progress(a, [second])
    assert (again.accepted, again.duplicates) == (0, 1)
    conflict = setup.queue.progress(a, [update(claim, 2, state="failed")])
    old = setup.queue.progress(a, [update(claim, 1, phase="select", language=None, profile=None)])
    assert conflict.rejected == old.rejected == 1
    snapshot = setup.fleet.query("SELECT * FROM fleet.progress_snapshots")[0]
    assert (snapshot.last_sequence, snapshot.state) == (2, "completed")


def test_progress_from_another_generation_or_a_lost_lease_is_refused(setup):
    setup.fleet.scan()
    claim = setup.queue.claim("worker-1", [], ["standard"])
    stale = setup.queue.progress(authority(claim), [update(claim, 1, generation=9)])
    assert stale.rejected == 1
    expire(setup.fleet)
    rejects("lost_authority", lambda: setup.queue.progress(authority(claim), [update(claim, 2)]))


def test_worker_clock_skew_cannot_make_progress_newer(setup):
    setup.fleet.scan()
    claim = setup.queue.claim("worker-1", [], ["standard"])
    future = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    setup.queue.progress(authority(claim), [update(claim, 1, observed_at=future)])
    row = setup.fleet.query("SELECT received_at, observed_at FROM fleet.progress_snapshots")[0]
    assert row.received_at < row.observed_at - timedelta(days=29)


def test_counter_only_progress_is_coalesced(setup):
    setup.fleet.scan()
    claim = setup.queue.claim("worker-1", [], ["standard"])
    a = authority(claim)
    counted = {"completed_units": 1, "total_units": 5, "unit": "profiles"}
    setup.queue.progress(a, [update(claim, 1, **counted)])
    setup.queue.progress(a, [update(claim, 2, **(counted | {"completed_units": 2}))])
    snapshot = setup.fleet.query("SELECT * FROM fleet.progress_snapshots")[0]
    assert (snapshot.last_sequence, snapshot.completed_units) == (1, 1)
    setup.fleet.clock.offset_seconds += 6
    setup.queue.progress(a, [update(claim, 3, **(counted | {"completed_units": 3}))])
    snapshot = setup.fleet.query("SELECT * FROM fleet.progress_snapshots")[0]
    assert (snapshot.last_sequence, snapshot.completed_units) == (3, 3)
    assert setup.count("attempt_milestones") == 1


# Backends


def test_local_backend_stops_the_whole_process_group(tmp_path, monkeypatch):
    backend = backends.LocalBackend(tmp_path, environ={"PATH": os.environ["PATH"]})
    script = tmp_path / "child.py"
    script.write_text(
        "import subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "time.sleep(60)\n"
    )
    monkeypatch.setattr(backends, "RUNNER", (str(script),))
    handle = backend.start(_claim("att-local-001"), tmp_path)
    pid = int(handle.resource_id)
    assert backend.poll(handle) is None
    backend.stop(handle, 1)
    with pytest.raises(ProcessLookupError):
        os.killpg(pid, 0)


def test_local_backend_passes_no_credentials(tmp_path, monkeypatch):
    backend = backends.LocalBackend(
        tmp_path, environ={"PATH": os.environ["PATH"], "VERIFLOW_FLEET_DATABASE_URL": "secret"}
    )
    script = tmp_path / "env.py"
    script.write_text(
        "import json, os, sys\n"
        "open(sys.argv[1] + '/env.json', 'w').write(json.dumps(dict(os.environ)))\n"
    )
    monkeypatch.setattr(backends, "RUNNER", (str(script),))
    handle = backend.start(_claim("att-local-002"), tmp_path)
    assert backends.wait_for(lambda: backend.poll(handle), 10) == 0
    env = json.loads((tmp_path / "env.json").read_text())
    assert "VERIFLOW_FLEET_DATABASE_URL" not in env
    assert env["HOME"] == str(tmp_path)


def test_container_backend_is_restricted_and_mounts_no_engine_socket(tmp_path):
    resource = CONFIG.catalog.resource_class("standard")
    argv = backends.ContainerBackend("registry.example/veriflow@sha256:" + "a" * 64, resource).argv(
        _claim("att-cont-0001"), tmp_path
    )
    joined = " ".join(argv)
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "no-new-privileges"):
        assert flag in joined
    assert "docker.sock" not in joined and argv.count("--volume") == 1
    assert f"{tmp_path.absolute()}:/work:rw" in argv
    assert argv[-4:] == ["-I", "-m", "veriflow.fleet.runner", "/work"]
    assert "--memory" in argv and "8192m" in argv


def _claim(attempt_id):
    return SimpleNamespace(attempt=SimpleNamespace(attempt_id=attempt_id))


def test_progress_after_the_terminal_result_is_refused(setup):
    setup.fleet.scan(input_document=RETAINED)
    worker = setup.worker()
    worker.run_once()
    worker.run_once()
    row = setup.fleet.query(
        "SELECT a.* FROM fleet.attempts a JOIN fleet.jobs j ON j.job_id = a.job_id "
        "WHERE j.stage = 'repository_scan'"
    )[0]
    late = Authority(row.job_id, row.attempt_id, row.owner, row.generation, row.execution_epoch)
    before = setup.fleet.query(
        "SELECT last_sequence FROM fleet.progress_snapshots WHERE attempt_id = :a", a=row.attempt_id
    )[0][0]

    claim = SimpleNamespace(
        job=SimpleNamespace(job_id=row.job_id, scan_id=setup.fleet.job(row.job_id).scan_id),
        attempt=SimpleNamespace(
            attempt_id=row.attempt_id,
            generation=row.generation,
            execution_epoch=row.execution_epoch,
        ),
    )
    rejects("lost_authority", lambda: setup.queue.progress(late, [update(claim, before + 1)]))
    after = setup.fleet.query(
        "SELECT last_sequence FROM fleet.progress_snapshots WHERE attempt_id = :a", a=row.attempt_id
    )[0][0]
    assert after == before


def test_log_messages_carry_only_safe_fields():
    from veriflow.fleet.worker import phase_of, profile_of, safe_message

    message, truncated = safe_message(
        {
            "step": "scan java/default",
            "status": "failed",
            "error": "secret /home/user/src/App.java: password=hunter2",
            "candidates": 3,
            "source_uri": "/work/input/source.zip",
        }
    )
    assert message == "scan java/default failed candidates=3" and not truncated
    long, cut = safe_message({"step": "select", "status": "completed", "reason": "x" * 9000})
    assert cut and len(long) == 8192
    assert phase_of("scan java/default").value == "scan"
    assert profile_of("scan java/java-spring-file-path-v1") == ("java", "java-spring-file-path-v1")
    assert phase_of("pipeline") is None
