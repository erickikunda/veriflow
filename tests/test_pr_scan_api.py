import asyncio
import json
import time

import pytest
from test_github_pr import HEAD
from test_pr_scan import API, ENV, change, github, joern_home  # noqa: F401
from test_triage import FakeAdapter, policy

from veriflow.csv_pipeline import PipelineOptions
from veriflow.persistence import PrScanRequest
from veriflow.pr_scan_api import create_app
from veriflow.pr_scan_config import PrScanConfig
from veriflow.pr_scan_service import Service, create_token, disable_token, list_tokens

URL = "https://github.com/octo/app/pull/7"
CHANGED = [change("LookupController.java")]


def call(app, method, path, token=None, body=None, headers=None):
    """One in-process ASGI request; returns (status, headers, decoded body)."""
    raw = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    sent = [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode())]
    if token:
        sent.append((b"authorization", f"Bearer {token}".encode()))
    for key, value in (headers or {}).items():
        sent.append((key.lower().encode(), value.encode()))
    path, _, query = path.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query.encode(),
        "headers": sent,
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 80),
    }
    messages = [{"type": "http.request", "body": raw, "more_body": False}]
    out = {"status": None, "headers": {}, "body": b""}

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            out["status"] = message["status"]
            out["headers"] = {k.decode(): v.decode() for k, v in message["headers"]}
        elif message["type"] == "http.response.body":
            out["body"] += message.get("body", b"")

    asyncio.run(app(scope, receive, send))
    text = out["body"]
    try:
        decoded = json.loads(text) if text else None
    except ValueError:
        decoded = text
    return out["status"], out["headers"], decoded


def config(**service):
    return PrScanConfig.model_validate_json(
        json.dumps(
            {
                "schema_version": "1",
                "default_cwes": ["CWE-89"],
                "hosts": [
                    {
                        "web_host": "github.com",
                        "token_env": "GITHUB_COM_PAT",
                        "classification": "synthetic",
                    }
                ],
                "service": {
                    "advisory_config": "unused",
                    "joern_home": "unused",
                    "budget_micro_usd": 1_000_000,
                    **service,
                },
            }
        )
    )


@pytest.fixture
def api(store, joern_home):  # noqa: F811
    made = []

    def build(files=CHANGED, adapter=None, start=True, **service):
        fake = github(files)
        adapter = adapter or FakeAdapter()
        options = PipelineOptions(
            config=policy(),
            adapter=adapter,
            joern_home=joern_home.path,
            unmetered=False,
            budget_micro_usd=1_000_000,
            max_requests=200,
            triage_concurrency=2,
        )
        svc = Service(
            store, config(**service), client_factory=lambda host: fake, environ=ENV, options=options
        )
        if start:
            svc.start()
        else:
            store.initialize()
            svc.root.mkdir(exist_ok=True)
        made.append(svc)
        token = create_token(store, "ci", ["github.com/octo/*"])["token"]
        return svc, create_app(svc), token, fake, adapter

    yield build
    for svc in made:
        svc.stop(timeout=10)


def wait_final(svc, run_id, seconds=30):
    state = svc.wait_for(run_id, seconds)
    assert state in {"completed", "completed_with_gaps", "no_supported_cwe", "failed", "cancelled"}
    return state


# Tokens and authentication


def test_tokens_store_only_a_digest(store, tmp_path):
    store.initialize()
    created = create_token(store, "ci", ["github.com/octo/*", "github.example.com/*/*"], True, 5)
    assert created["token"].startswith("vfpr_") and created["may_comment"] is True
    listed = list_tokens(store)["tokens"]
    assert [t["token_id"] for t in listed] == [created["token_id"]] and "token" not in listed[0]
    assert created["token"].encode() not in store.database.read_bytes()
    assert disable_token(store, created["token_id"])["disabled"] is True


@pytest.mark.parametrize(
    "patterns", [[], ["*"], ["github.com/*"], ["github.com/*/app"], ["GitHub.com/octo/app"]]
)
def test_token_patterns_are_checked(store, patterns):
    store.initialize()
    with pytest.raises(Exception, match="pattern"):
        create_token(store, "ci", patterns)


def test_authentication_and_rate_limit(api, store):
    svc, app, token, fake, _ = api(start=False)
    assert call(app, "GET", "/v1/config")[0] == 401
    assert call(app, "GET", "/v1/config", token="vfpr_" + "x" * 43)[0] == 401
    assert call(app, "GET", "/v1/config", token="not-a-token")[0] == 401
    status, headers, body = call(app, "GET", "/v1/config", token=token)
    assert status == 200 and body["default_cwes"] == ["CWE-89"]
    assert headers["x-content-type-options"] == "nosniff"
    assert "token" not in json.dumps(body["hosts"])
    limited = create_token(store, "slow", ["github.com/octo/*"], rate_limit_per_minute=2)
    for _ in range(2):
        assert call(app, "GET", "/v1/cwes", token=limited["token"])[0] == 200
    status, headers, body = call(app, "GET", "/v1/cwes", token=limited["token"])
    assert status == 429 and int(headers["retry-after"]) >= 1
    disable_token(store, limited["token_id"])
    svc.limiter.calls.clear()
    assert call(app, "GET", "/v1/cwes", token=limited["token"])[0] == 401


# Submission without a worker


def test_post_returns_fast_and_makes_no_github_call(api):
    svc, app, token, fake, _ = api(start=False)
    started = time.monotonic()
    status, _, body = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL})
    elapsed = time.monotonic() - started
    assert status == 202 and body["state"] == "queued" and elapsed < 0.3
    assert body["status_url"] == f"/v1/pr-scans/{body['run_id']}"
    assert body["effective_cwes"] == ["CWE-89"] and body["unsupported_cwes"] == []
    assert fake.calls == []
    status, _, error = call(app, "GET", f"/v1/pr-scans/{body['run_id']}/result", token)
    assert status == 409 and error["error"]["code"] == "not_final"


def test_idempotency_and_in_flight_dedup(api):
    svc, app, token, _, _ = api(start=False)
    key = {"Idempotency-Key": "ci-run-1"}
    first = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL}, key)[2]
    again = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL}, key)[2]
    assert again["run_id"] == first["run_id"] and again["deduplicated"] is False
    status, _, conflict = call(
        app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "cwes": ["CWE-22"]}, key
    )
    assert status == 409 and conflict["error"]["code"] == "idempotency_conflict"
    same = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL + "/files"})[2]
    assert same["run_id"] == first["run_id"] and same["deduplicated"] is True
    other = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "triage_scope": "all"})[2]
    assert other["run_id"] != first["run_id"]


def test_request_errors_name_fields_never_values(api):
    svc, app, token, fake, _ = api(start=False)
    status, _, body = call(app, "POST", "/v1/pr-scans", token, {"pr_url": "https://evil/x"})
    assert status == 400 and body["error"]["field"] == "pr_url" and "evil" not in json.dumps(body)
    status, _, body = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "cwes": ["SQLi"]})
    assert status == 422 and body["error"]["code"] == "invalid_cwes"
    assert "SQLi" not in json.dumps(body)
    status, _, body = call(
        app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "secret_field": "hunter2"}
    )
    assert status == 422 and body["error"]["field"] == "secret_field"
    assert "hunter2" not in json.dumps(body)
    assert call(app, "POST", "/v1/pr-scans", token, b"{not json")[0] == 422
    status, _, body = call(app, "POST", "/v1/pr-scans", token, b"x" * (65 * 1024))
    assert status == 413
    assert fake.calls == []


def test_repository_outside_token_patterns_is_forbidden(api, store):
    svc, app, _, fake, _ = api(start=False)
    narrow = create_token(store, "narrow", ["github.com/other/*"])["token"]
    status, _, body = call(app, "POST", "/v1/pr-scans", narrow, {"pr_url": URL})
    assert status == 403 and body["error"]["code"] == "repository_not_allowed"
    assert fake.calls == []


def test_queue_depth_is_capped(api):
    svc, app, token, _, _ = api(start=False, max_queue_depth=1)
    assert call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL})[0] == 202
    status, headers, body = call(
        app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "triage_scope": "all"}
    )
    assert status == 503 and body["error"]["code"] == "queue_full" and headers["retry-after"]


def test_cancel_queued_and_final(api):
    svc, app, token, _, _ = api(start=False)
    run_id = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL})[2]["run_id"]
    status, _, body = call(app, "POST", f"/v1/pr-scans/{run_id}/cancel", token)
    assert status == 200 and body["state"] == "cancelled"
    assert call(app, "POST", f"/v1/pr-scans/{run_id}/cancel", token)[0] == 409
    kinds = [
        e["kind"] for e in call(app, "GET", f"/v1/pr-scans/{run_id}/events", token)[2]["events"]
    ]
    assert kinds == ["queued", "cancelled"]


# With the worker


def test_end_to_end_with_wait_and_every_view(api):
    svc, app, token, fake, adapter = api()
    status, _, body = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "wait_seconds": 30})
    assert status == 200 and body["state"] == "completed", body
    result = body["result"]
    run_id = body["run_id"]
    assert result["run_id"] == run_id and result["veriflow_run_id"] != run_id
    assert result["pull_request"]["head_sha"] == HEAD and adapter.calls == 1
    view = call(app, "GET", f"/v1/pr-scans/{run_id}", token)[2]
    assert view["state"] == "completed" and view["head_sha"] == HEAD
    assert view["last_step"]["step"] == "export run ledgers"
    assert call(app, "GET", f"/v1/pr-scans/{run_id}/result", token)[2] == result
    kinds = [
        e["kind"] for e in call(app, "GET", f"/v1/pr-scans/{run_id}/events", token)[2]["events"]
    ]
    assert kinds == ["queued", "started", "acquired", "finished"]
    candidate_id = result["candidates"][0]["candidate_id"]
    detail = call(app, "GET", f"/v1/pr-scans/{run_id}/candidates/{candidate_id}", token)[2]
    assert detail["evidence_bundle"]["bundle_id"] and len(detail["triage_history"]) == 1
    reports = call(app, "GET", f"/v1/pr-scans/{run_id}/reports", token)[2]["reports"]
    report_id = reports[0]["report_id"]
    path = f"/v1/pr-scans/{run_id}/reports/{report_id}"
    assert call(app, "GET", path, token)[2]["report_id"] == report_id
    status, headers, html = call(app, "GET", path + "?format=html", token)
    assert status == 200 and headers["content-disposition"].startswith("attachment;")
    assert "sandbox" in headers["content-security-policy"]
    status, headers, sarif = call(app, "GET", path + "?format=sarif", token)
    assert status == 200 and headers["content-type"] == "application/sarif+json"
    assert call(app, "GET", path + "?format=pdf", token)[0] == 422


def test_same_head_reuses_a_finished_result_without_model_calls(api):
    svc, app, token, fake, adapter = api()
    first = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "wait_seconds": 30})[2]
    assert adapter.calls == 1
    second = call(app, "POST", f"/v1/pr-scans/{first['run_id']}/rescan", token)[2]
    assert wait_final(svc, second["run_id"]) == "completed"
    result = call(app, "GET", f"/v1/pr-scans/{second['run_id']}/result", token)[2]
    assert result["reused_from"] == first["run_id"] and result["run_id"] == second["run_id"]
    assert adapter.calls == 1
    assert [c["candidate_id"] for c in result["candidates"]] == [
        c["candidate_id"] for c in first["result"]["candidates"]
    ]
    # Only the head was read; no second archive was fetched.
    assert sum("tarball" in url for url, _ in fake.calls) == 1


def test_cancel_while_running_stops_before_import(api):
    svc, app, token, fake, adapter = api(start=False)
    run_id = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL})[2]["run_id"]
    original = fake.download

    def cancelling(url, *args):
        if "tarball" in url:
            with svc.store.transaction() as session:
                session.get(PrScanRequest, run_id).cancel_requested = True
        return original(url, *args)

    fake.download = cancelling
    svc.run_one(*svc._claim())
    view = call(app, "GET", f"/v1/pr-scans/{run_id}", token)[2]
    assert view["state"] == "cancelled" and view["veriflow_run_id"] is None
    assert adapter.calls == 0


def test_restart_resumes_in_place_without_a_second_charge(api):
    svc, app, token, fake, adapter = api(start=False)
    run_id = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL})[2]["run_id"]
    svc.run_one(*svc._claim())
    assert adapter.calls == 1
    # As if the process died after the model call and before the run was marked final.
    with svc.store.transaction() as session:
        row = session.get(PrScanRequest, run_id)
        row.state, row.result_sha256, row.finished_at = "running", None, None
    svc.recover()
    claimed = svc._claim()
    assert claimed[0] == run_id and claimed[2] == 2
    svc.run_one(*claimed)
    view = call(app, "GET", f"/v1/pr-scans/{run_id}", token)[2]
    assert view["state"] == "completed" and view["attempts"] == 2
    assert adapter.calls == 1
    assert sum("tarball" in url for url, _ in fake.calls) == 1
    kinds = [
        e["kind"] for e in call(app, "GET", f"/v1/pr-scans/{run_id}/events", token)[2]["events"]
    ]
    assert "requeued_after_restart" in kinds


def test_history_is_filtered_by_token_scope(api, store):
    svc, app, token, _, _ = api(start=False)
    run_id = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL})[2]["run_id"]
    runs = call(app, "GET", "/v1/pr-scans?repository=github.com/octo/app&number=7", token)[2]
    assert [r["run_id"] for r in runs["runs"]] == [run_id]
    other = create_token(store, "other", ["github.com/else/*"])["token"]
    assert call(app, "GET", "/v1/pr-scans", other)[2]["runs"] == []
    assert call(app, "GET", f"/v1/pr-scans/{run_id}", other)[0] == 404


def test_preview_reads_metadata_only(api):
    svc, app, token, fake, adapter = api(start=False)
    status, _, body = call(
        app, "POST", "/v1/pr-scans/preview", token, {"pr_url": URL, "cwes": ["CWE-1336"]}
    )
    assert status == 200 and body["languages"] == ["java"]
    assert body["planned_profiles"] == [{"language": "java", "discovery_profile": "default"}]
    assert body["cwes"]["unsupported_cwes"] == ["CWE-1336"]
    assert not any("tarball" in url for url, _ in fake.calls) and adapter.calls == 0


def test_operations_routes(api):
    svc, app, token, _, _ = api()
    assert call(app, "GET", "/v1/health")[2] == {"status": "alive"}
    status, _, ready = call(app, "GET", "/v1/ready")
    assert status == 200 and ready["checks"]["token:github.com"] is True
    cwes = call(app, "GET", "/v1/cwes", token)[2]
    assert cwes["default_cwes"] == ["CWE-89"] and cwes["report_kind"] == "pr_scan_cwe_catalog"


def test_ready_reports_a_missing_token(api, monkeypatch):
    svc, app, _, _, _ = api()
    svc.environ = {}
    status, _, ready = call(app, "GET", "/v1/ready")
    assert status == 503 and ready["checks"]["token:github.com"] is False


def test_openapi_matches_golden(api):
    from pr_scan_openapi_golden import GOLDEN, render

    svc, app, _, _, _ = api(start=False)
    assert GOLDEN.read_text() == render(app), (
        "run: uv run python tests/pr_scan_openapi_golden.py --write"
    )


def test_real_socket_round_trip(api):
    import threading
    import urllib.request

    import uvicorn

    svc, app, token, _, _ = api(start=False)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    try:
        port = server.servers[0].sockets[0].getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/v1/health", timeout=5) as response:
            assert json.loads(response.read()) == {"status": "alive"}
        request = urllib.request.Request(
            f"{base}/v1/pr-scans",
            data=json.dumps({"pr_url": URL}).encode(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        started = time.monotonic()
        with urllib.request.urlopen(request, timeout=5) as response:
            assert response.status == 202 and json.loads(response.read())["state"] == "queued"
        assert time.monotonic() - started < 0.3
    finally:
        server.should_exit = True
        thread.join(10)


def test_token_cli_prints_the_token_once(tmp_path):
    from typer.testing import CliRunner

    from veriflow.cli import app as cli

    state = ["--state-dir", str(tmp_path / "state")]
    runner = CliRunner()
    created = runner.invoke(cli, [*state, "api-token-create", "ci", "--repo", "github.com/octo/*"])
    assert created.exit_code == 0, created.output
    body = json.loads(created.output)
    listed = json.loads(runner.invoke(cli, [*state, "api-token-list"]).output)
    assert listed["tokens"][0]["token_id"] == body["token_id"] and body["token"] not in str(listed)
    bad = runner.invoke(cli, [*state, "api-token-create", "ci", "--repo", "*"])
    assert bad.exit_code == 1
    disabled = runner.invoke(cli, [*state, "api-token-disable", body["token_id"]])
    assert json.loads(disabled.output)["disabled"] is True
