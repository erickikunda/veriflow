import http.server
import json
import subprocess
import sys
import threading

import pytest
from test_triage import FakeAdapter, policy
from test_triage import evidence_fixture as evidence_fixture

from veriflow import models
from veriflow.bundles import build_bundle
from veriflow.domain import VeriFlowError
from veriflow.persistence import (
    WORKER_BUSY,
    TriageCall,
    calls_in_flight,
    calls_may_be_in_flight,
    exclusive_worker,
)
from veriflow.triage import (
    DEFERRED,
    PendingTriage,
    finish_triage,
    mark_interrupted,
    prepare_triage,
    set_budget,
    triage,
    triage_report,
)


@pytest.fixture
def bundle_id(store, evidence_fixture):
    run, attempt, fingerprint, _ = evidence_fixture()
    set_budget(store, run, 1_000_000)
    return build_bundle(store, attempt, fingerprint)["bundle_id"]


def rows(store):
    with store.transaction() as session:
        return {
            call.request_key: (call.state, call.charged_micro_usd)
            for call in session.query(TriageCall)
        }


def test_prepare_and_finish_record_what_triage_records(store, bundle_id):
    whole = triage(store, bundle_id, policy(), FakeAdapter(), "whole")
    pending = prepare_triage(store, bundle_id, policy(), FakeAdapter(), "split")
    assert isinstance(pending, PendingTriage)
    assert rows(store)["split"][0] == "running"
    split = finish_triage(store, pending, lambda: FakeAdapter().invoke(pending.body))
    ignore = {"triage_id", "created_at"}
    assert {k: v for k, v in whole.items() if k not in ignore} == {
        k: v for k, v in split.items() if k not in ignore
    }
    assert rows(store)["split"] == rows(store)["whole"]


def test_worker_lock_is_free_while_the_call_is_pending(store, bundle_id):
    pending = prepare_triage(store, bundle_id, policy(), FakeAdapter(), "free")
    with exclusive_worker(store.root):
        pass
    finish_triage(store, pending, lambda: FakeAdapter().invoke(pending.body))


def test_prepare_leaves_other_running_rows_and_mark_interrupted_sweeps(store, bundle_id):
    first = prepare_triage(store, bundle_id, policy(), FakeAdapter(), "first")
    prepare_triage(store, bundle_id, policy(), FakeAdapter(), "second")
    assert rows(store)["first"][0] == rows(store)["second"][0] == "running"
    finish_triage(store, first, lambda: FakeAdapter().invoke(first.body))
    mark_interrupted(store, first.result["run_id"])
    assert rows(store)["first"][0] != "unknown" and rows(store)["second"][0] == "unknown"
    # A plain triage call still sweeps, as before.
    third = prepare_triage(store, bundle_id, policy(), FakeAdapter(), "third")
    triage(store, bundle_id, policy(), FakeAdapter(), "fourth")
    assert rows(store)["third"][0] == "unknown"
    assert third.reservation == rows(store)["third"][1]


def test_pending_reservations_count_against_the_budget(store, evidence_fixture):
    run, attempt, fingerprint, _ = evidence_fixture()
    bundle = build_bundle(store, attempt, fingerprint)["bundle_id"]
    one = prepare_triage(store, bundle, policy(), FakeAdapter(), "probe", unmetered=True)
    # The pending probe holds one reservation; room for one more, not two.
    set_budget(store, run, one.reservation * 3 - 1)
    second = prepare_triage(store, bundle, policy(), FakeAdapter(), "second")
    third = prepare_triage(store, bundle, policy(), FakeAdapter(), "third")
    assert isinstance(second, PendingTriage)
    assert third["state"] == "budget_exhausted"


def test_rate_limited_releases_the_reservation(store, bundle_id):
    pending = prepare_triage(store, bundle_id, policy(), FakeAdapter(), "busy")
    assert pending.reservation > 0

    def refused():
        raise models.RateLimited("Provider rate limit reached; the request was not processed")

    result = finish_triage(store, pending, refused)
    assert result["state"] == "rate_limited" and result["disposition"] == "abstain"
    assert rows(store)["busy"] == ("rate_limited", 0)
    assert "429" in result["accounting_note"]


def test_other_provider_errors_stay_unknown(store, bundle_id):
    pending = prepare_triage(store, bundle_id, policy(), FakeAdapter(), "gone")

    def failed():
        raise VeriFlowError("Provider request failed; charge may be unknown")

    assert finish_triage(store, pending, failed)["state"] == "unknown"
    assert rows(store)["gone"] == ("unknown", pending.reservation)


@pytest.mark.parametrize("code,error", [(75, models.RateLimited), (1, VeriFlowError)])
def test_child_exit_status_maps_to_error(monkeypatch, code, error):
    config = ollama()
    result = subprocess.CompletedProcess([], code, b"", b"")
    monkeypatch.setattr(models.subprocess, "run", lambda *args, **kwargs: result)
    with pytest.raises(error) as raised:
        models.OllamaAdapter(config).invoke({})
    assert (type(raised.value) is models.RateLimited) == (code == 75)


def ollama(port=11434):
    return models.ModelConfig.model_validate(
        {
            "provider": "ollama",
            "model": "local-model",
            "endpoint": f"http://127.0.0.1:{port}/api/chat",
            "allowed_endpoint_hosts": ["127.0.0.1"],
            "allow_source_transmission": True,
        }
    )


@pytest.mark.parametrize("status,code", [(429, 75), (500, 1), (401, 1)])
def test_real_child_exits_75_only_for_http_429(status, code):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = ollama(server.server_address[1])
        child = subprocess.run(
            [sys.executable, "-I", "-m", "veriflow.models"],
            input=json.dumps({"config": config.model_dump(), "body": {"model": "x"}}).encode(),
            capture_output=True,
            timeout=30,
            check=False,
        )
    finally:
        server.shutdown()
    assert child.returncode == code
    assert child.stdout == b"" and child.stderr == b""


def test_finish_waits_for_a_busy_worker_lock(store, bundle_id):
    pending = prepare_triage(store, bundle_id, policy(), FakeAdapter(), "wait")
    held, release = threading.Event(), threading.Event()

    def holder():
        with exclusive_worker(store.root):
            held.set()
            release.wait(5)

    thread = threading.Thread(target=holder)
    thread.start()
    held.wait(5)
    with pytest.raises(VeriFlowError, match="already owns"):
        finish_triage(store, pending, lambda: FakeAdapter().invoke(pending.body))
    threading.Timer(1.0, release.set).start()
    result = finish_triage(store, pending, lambda: FakeAdapter().invoke(pending.body), 10)
    thread.join()
    assert result["state"] != "running" and rows(store)["wait"][0] == result["state"]


def test_budget_full_of_calls_in_flight_is_deferred_without_a_row(store, evidence_fixture):
    run, attempt, fingerprint, _ = evidence_fixture()
    bundle = build_bundle(store, attempt, fingerprint)["bundle_id"]
    probe = prepare_triage(store, bundle, policy(), FakeAdapter(), "probe", unmetered=True)
    # Room for one reservation plus the probe's real charge (140), not two reservations.
    set_budget(store, run, probe.reservation + 200)
    deferred = prepare_triage(store, bundle, policy(), FakeAdapter(), "later", defer=True)
    assert deferred is DEFERRED and "later" not in rows(store)
    # Once nothing is in flight, the same request is decided for real.
    finish_triage(store, probe, lambda: FakeAdapter().invoke(probe.body))
    decided = prepare_triage(store, bundle, policy(), FakeAdapter(), "later", defer=True)
    assert isinstance(decided, PendingTriage)


def test_without_defer_a_full_budget_is_stored_as_exhausted(store, evidence_fixture):
    run, attempt, fingerprint, _ = evidence_fixture()
    bundle = build_bundle(store, attempt, fingerprint)["bundle_id"]
    probe = prepare_triage(store, bundle, policy(), FakeAdapter(), "probe", unmetered=True)
    set_budget(store, run, probe.reservation + 1)
    result = prepare_triage(store, bundle, policy(), FakeAdapter(), "now")
    assert result["state"] == "budget_exhausted" and rows(store)["now"][0] == "budget_exhausted"


def test_plain_triage_does_not_sweep_while_calls_are_in_flight(store, bundle_id):
    pending = prepare_triage(store, bundle_id, policy(), FakeAdapter(), "flying")
    with calls_in_flight(store.root):
        assert calls_may_be_in_flight(store.root)
        triage(store, bundle_id, policy(), FakeAdapter(), "other")
        assert rows(store)["flying"][0] == "running"
    assert not calls_may_be_in_flight(store.root)
    triage(store, bundle_id, policy(), FakeAdapter(), "after")
    assert rows(store)["flying"][0] == "unknown"
    assert pending.reservation == rows(store)["flying"][1]


def test_second_holder_of_calls_in_flight_is_refused(store):
    with calls_in_flight(store.root):
        with pytest.raises(VeriFlowError, match="in flight"):
            with calls_in_flight(store.root):
                pass


def test_rate_limited_rows_do_not_use_the_request_cap(store, evidence_fixture):
    run, attempt, fingerprint, _ = evidence_fixture()
    bundle = build_bundle(store, attempt, fingerprint)["bundle_id"]
    set_budget(store, run, 1_000_000, max_requests=1)

    def refused():
        raise models.RateLimited("Provider rate limit reached; the request was not processed")

    for key in ("a", "b", "c"):
        pending = prepare_triage(store, bundle, policy(), FakeAdapter(), key)
        finish_triage(store, pending, refused)
    ledger = triage_report(store, run)
    assert ledger["request_count"] == 0 and ledger["remaining_requests"] == 1
    assert ledger["total"] == 3
    assert triage(store, bundle, policy(), FakeAdapter(), "d")["state"] != "rate_limited"
    with pytest.raises(VeriFlowError, match="request limit exhausted"):
        triage(store, bundle, policy(), FakeAdapter(), "e")


def test_mark_interrupted_returns_the_number_marked(store, bundle_id):
    prepare_triage(store, bundle_id, policy(), FakeAdapter(), "one")
    prepare_triage(store, bundle_id, policy(), FakeAdapter(), "two")
    run_id = rows_run(store)
    assert mark_interrupted(store, run_id) == 2 and mark_interrupted(store, run_id) == 0


def rows_run(store):
    with store.transaction() as session:
        return session.query(TriageCall).first().run_id


def test_retry_helper_waits_and_reports_each_retry():
    calls, waits, notes = [], [], []

    def call():
        calls.append(1)
        if len(calls) < 3:
            raise models.RateLimited("busy")
        return "reply"

    assert models.retry_rate_limited(call, waits.append, lambda *n: notes.append(n)) == "reply"
    assert waits == [5, 10] and notes == [(1, 5), (2, 10)]


def test_retry_helper_gives_up_after_the_last_retry():
    attempts, waits = [], []

    def always_refused():
        attempts.append(1)
        raise models.RateLimited("busy")

    with pytest.raises(models.RateLimited):
        models.retry_rate_limited(always_refused, waits.append)
    assert len(attempts) == models.RATE_LIMIT_RETRIES + 1 and waits == [5, 10, 20, 40]


@pytest.mark.parametrize("status,code", [(429, 75), (503, 1)])
def test_real_discovery_child_exits_75_only_for_http_429(status, code):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        payload = {"config": ollama(server.server_address[1]).model_dump(), "body": {"model": "x"}}
        child = subprocess.run(
            [sys.executable, "-I", "-m", "veriflow.llm_discovery"],
            input=json.dumps(payload).encode(),
            capture_output=True,
            timeout=30,
            check=False,
        )
    finally:
        server.shutdown()
    assert child.returncode == code
    assert child.stdout == b"" and child.stderr == b""


@pytest.mark.parametrize("code,error", [(75, models.RateLimited), (1, VeriFlowError)])
def test_discovery_parent_maps_child_exit_status(monkeypatch, code, error):
    from veriflow import llm_discovery

    result = subprocess.CompletedProcess([], code, b"", b"")
    monkeypatch.setattr(llm_discovery.subprocess, "run", lambda *args, **kwargs: result)
    with pytest.raises(error) as raised:
        llm_discovery.invoke_live(ollama(), {})
    assert (type(raised.value) is models.RateLimited) == (code == 75)


def test_calls_in_flight_waits_out_a_short_probe(store):
    import fcntl

    held = threading.Event()

    def probe():
        with (store.root / "inflight.lock").open("a") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            held.set()
            threading.Event().wait(0.4)

    thread = threading.Thread(target=probe)
    thread.start()
    held.wait(5)
    with pytest.raises(VeriFlowError, match="in flight"):
        with calls_in_flight(store.root):
            pass
    with calls_in_flight(store.root, wait_seconds=5):
        pass
    thread.join()


def test_busy_worker_is_not_retried_when_the_operation_already_waited():
    from veriflow import csv_pipeline

    attempts = []

    def busy():
        attempts.append(1)
        raise VeriFlowError(csv_pipeline.WORKER_BUSY)

    log = type("Log", (), {"write": lambda self, **event: None})()
    with pytest.raises(VeriFlowError):
        csv_pipeline.with_retry(log, "finish", busy, worker=False)
    assert len(attempts) == 1


def hold_worker(store, seconds):
    """Hold the worker lock on another thread for a while; returns once it is held."""
    held = threading.Event()

    def holder():
        with exclusive_worker(store.root):
            held.set()
            threading.Event().wait(seconds)

    thread = threading.Thread(target=holder)
    thread.start()
    held.wait(5)
    return thread


def test_patient_workers_wait_for_the_lock_instead_of_failing(store):
    from veriflow.persistence import patience, patient_workers

    thread = hold_worker(store, 0.6)
    with pytest.raises(VeriFlowError, match="already owns"):
        with exclusive_worker(store.root):
            pass
    with patient_workers(10):
        assert patience() == 10
        with exclusive_worker(store.root):
            pass
    assert patience() == 0
    thread.join()


def test_paused_worker_lets_another_worker_in_and_takes_the_lock_back(store):
    inside, order = threading.Event(), []

    def other():
        inside.wait(5)
        with exclusive_worker(store.root, wait_seconds=5):
            order.append("other")

    thread = threading.Thread(target=other)
    thread.start()
    with exclusive_worker(store.root) as worker:
        with worker.paused():
            inside.set()
            thread.join(5)
            order.append("paused")
        # Held again: nobody else can enter now.
        with pytest.raises(VeriFlowError, match="already owns"):
            with exclusive_worker(store.root):
                pass
    assert order == ["other", "paused"]


def test_patient_mode_does_not_retry_a_busy_worker_again():
    from veriflow import csv_pipeline
    from veriflow.persistence import patient_workers

    busy = VeriFlowError(csv_pipeline.WORKER_BUSY)
    assert csv_pipeline.transient(busy)
    with patient_workers(5):
        assert not csv_pipeline.transient(busy)


def other_process_takes_worker(root):
    """Try the worker lock from a separate process; returns its answer."""
    code = (
        "import sys; from pathlib import Path\n"
        "from veriflow.persistence import exclusive_worker\n"
        "try:\n"
        "    with exclusive_worker(Path(sys.argv[1])):\n"
        "        print('entered')\n"
        "except Exception as exc:\n"
        "    print(exc)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code, str(root)], capture_output=True, text=True, timeout=60
    )
    return done.stdout.strip()


def test_paused_worker_stays_busy_for_other_processes(store):
    with exclusive_worker(store.root) as worker:
        with worker.paused():
            assert other_process_takes_worker(store.root) == WORKER_BUSY
            # This process's other threads still get in.
            with exclusive_worker(store.root):
                pass
    assert other_process_takes_worker(store.root) == "entered"


def test_failed_take_back_leaves_the_lock_not_held(store):
    entered, release = threading.Event(), threading.Event()

    def holder():
        with exclusive_worker(store.root, wait_seconds=5):
            entered.set()
            release.wait(5)

    thread = threading.Thread(target=holder)
    with exclusive_worker(store.root) as worker:
        with pytest.raises(VeriFlowError, match="already owns"):
            with worker.paused(wait_back=0.2):
                thread.start()
                entered.wait(5)
        assert not worker.held
    # Leaving exclusive_worker did not release the other thread's lock.
    with pytest.raises(VeriFlowError, match="already owns"):
        with exclusive_worker(store.root):
            pass
    release.set()
    thread.join(5)
    assert other_process_takes_worker(store.root) == "entered"
