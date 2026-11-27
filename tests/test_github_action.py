import importlib.util
import json
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from test_pr_comment import comment_api, run_queued  # noqa: F401
from test_pr_scan import joern_home  # noqa: F401

from veriflow.pr_comment import marker

SCRIPT = Path(__file__).parents[1] / "integrations" / "github-action" / "veriflow_action.py"
spec = importlib.util.spec_from_file_location("veriflow_action", SCRIPT)
action = importlib.util.module_from_spec(spec)
spec.loader.exec_module(action)

PULL_EVENT = {"pull_request": {"number": 7, "draft": False}}


def env(tmp_path, **extra):
    return {
        "VERIFLOW_API_URL": "https://veriflow.example.com",
        "VERIFLOW_API_TOKEN": "vfpr_" + "a" * 43,
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_REPOSITORY": "octo/app",
        "GITHUB_RUN_ID": "99",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_ACTOR": "octocat",
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        **extra,
    }


class FakeApi:
    """Scripted answers by (method, path); the last answer repeats."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, base, bearer, sleep):
        self.base, self.bearer = base, bearer
        return self

    def call(self, method, path, body=None, headers=None):
        self.calls.append((method, path, body, headers))
        queue = self.answers[(method, path)]
        return queue.pop(0) if len(queue) > 1 else queue[0]


def result(review=1, state="completed"):
    rows = [
        {
            "triage": {
                "source": "model",
                "state": "completed",
                "model_assessment_unverified": "needs_review",
            }
        }
    ] * review + [{"triage": {"state": "not_requested"}}]
    return {"state": state, "candidates": rows, "cwes": {"unsupported": ["CWE-1336"]}}


def api(state="completed", review=1, comment_url="https://github.com/octo/app/pull/7#c1"):
    run = "/v1/pr-scans/r1"
    return FakeApi(
        {
            ("POST", "/v1/pr-scans"): [(202, {"run_id": "r1", "state": "queued"})],
            ("GET", run): [
                (200, {"state": "running"}),
                (200, {"state": state, "comment_url": None}),
                (200, {"state": state, "comment_url": comment_url}),
            ],
            ("GET", run + "/result"): [(200, result(review, state))],
        }
    )


def outputs(tmp_path):
    return dict(line.split("=", 1) for line in (tmp_path / "output").read_text().splitlines())


# Events


def test_pull_request_event(tmp_path):
    fake = api()
    code = action.run(env(tmp_path), PULL_EVENT, fake, sleep=lambda s: None)
    assert code == 0
    method, path, body, headers = fake.calls[0]
    assert body["pr_url"] == "https://github.com/octo/app/pull/7" and body["comment"] is True
    assert body["cwe_mode"] == "add" and "cwes" not in body
    assert body["trigger"] == {
        "source": "github_action",
        "event": "pull_request",
        "actor": "octocat",
        "workflow_run_url": "https://github.com/octo/app/actions/runs/99",
    }
    assert headers == {"Idempotency-Key": "gha:99:1:7"}
    out = outputs(tmp_path)
    assert out["run-id"] == "r1" and out["state"] == "completed" and out["needs-review"] == "1"
    assert out["comment-url"].endswith("#c1") and out["candidates"] == "2"
    summary = (tmp_path / "summary").read_text()
    assert "not a security verdict" in summary and "`CWE-1336`" in summary


def test_enterprise_server_url_builds_the_pr_url(tmp_path):
    fake = api()
    action.run(
        env(tmp_path, GITHUB_SERVER_URL="https://github.example.com"),
        PULL_EVENT,
        fake,
        sleep=lambda s: None,
    )
    assert fake.calls[0][2]["pr_url"] == "https://github.example.com/octo/app/pull/7"


def test_workflow_dispatch_inputs(tmp_path):
    fake = api()
    event = {"inputs": {"pr_number": "12", "cwes": "CWE-79 cwe-918", "cwe_mode": "replace"}}
    action.run(env(tmp_path, GITHUB_EVENT_NAME="workflow_dispatch"), event, fake, sleep=print)
    body = fake.calls[0][2]
    assert body["pr_url"].endswith("/pull/12") and body["cwes"] == ["CWE-79", "cwe-918"]
    assert body["cwe_mode"] == "replace"


@pytest.mark.parametrize(
    ("comment", "association", "expected"),
    [
        ("/veriflow scan", "MEMBER", ([], "add")),
        (
            "/veriflow scan CWE-89 CWE-79 --replace\nthanks",
            "OWNER",
            (["CWE-89", "CWE-79"], "replace"),
        ),
        ("/veriflow scan", "NONE", None),
        ("/veriflow scanner", "OWNER", None),
        ("please /veriflow scan", "OWNER", None),
    ],
)
def test_issue_comment_command(tmp_path, comment, association, expected):
    fake = api()
    event = {
        "issue": {"number": 7, "pull_request": {"url": "x"}},
        "comment": {"body": comment, "author_association": association},
    }
    code = action.run(env(tmp_path, GITHUB_EVENT_NAME="issue_comment"), event, fake, sleep=print)
    assert code == 0
    if expected is None:
        assert fake.calls == []
    else:
        body = fake.calls[0][2]
        assert (body.get("cwes", []), body["cwe_mode"]) == expected


def test_comment_command_rejects_other_words(tmp_path, capsys):
    event = {
        "issue": {"number": 7, "pull_request": {"url": "x"}},
        "comment": {"body": "/veriflow scan now", "author_association": "OWNER"},
    }
    fake = api()
    code = action.run(env(tmp_path, GITHUB_EVENT_NAME="issue_comment"), event, fake, sleep=print)
    assert code == 1 and fake.calls == [] and "only CWE identifiers" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("name", "event"),
    [
        ("issue_comment", {"issue": {"number": 7}, "comment": {"body": "/veriflow scan"}}),
        ("pull_request", {"pull_request": {"number": 7, "draft": True}}),
        ("push", {}),
    ],
)
def test_events_that_do_nothing(tmp_path, name, event, capsys):
    fake = api()
    assert action.run(env(tmp_path, GITHUB_EVENT_NAME=name), event, fake, sleep=print) == 0
    assert fake.calls == [] and "::notice::" in capsys.readouterr().out


def test_drafts_on_request(tmp_path):
    fake = api()
    event = {"pull_request": {"number": 7, "draft": True}}
    action.run(env(tmp_path, VERIFLOW_INCLUDE_DRAFTS="true"), event, fake, sleep=print)
    assert fake.calls


# Exit codes


@pytest.mark.parametrize(
    ("fail_on", "state", "review", "code"),
    [
        ("never", "completed", 1, 0),
        ("never", "failed", 0, 0),
        ("needs-review", "completed", 1, 1),
        ("needs-review", "completed", 0, 0),
        ("needs-review", "failed", 0, 1),
        ("scan-error", "failed", 0, 1),
        ("scan-error", "completed", 1, 0),
    ],
)
def test_fail_on(tmp_path, fail_on, state, review, code):
    fake = api(state, review)
    assert (
        action.run(env(tmp_path, VERIFLOW_FAIL_ON=fail_on), PULL_EVENT, fake, sleep=print) == code
    )


def test_timeout_leaves_the_scan_running(tmp_path, capsys):
    fake = FakeApi(
        {
            ("POST", "/v1/pr-scans"): [(202, {"run_id": "r1", "state": "queued"})],
            ("GET", "/v1/pr-scans/r1"): [(200, {"state": "running"})],
        }
    )
    moment = [0.0]

    def sleep(seconds):
        moment[0] += seconds

    code = action.run(
        env(tmp_path, VERIFLOW_WAIT_MINUTES="1"), PULL_EVENT, fake, sleep, lambda: moment[0]
    )
    assert code == 0 and "still running" in capsys.readouterr().out
    assert outputs(tmp_path)["state"] == "running"
    code = action.run(
        env(tmp_path, VERIFLOW_WAIT_MINUTES="1", VERIFLOW_FAIL_ON="scan-error"),
        PULL_EVENT,
        fake,
        sleep,
        lambda: moment[0],
    )
    assert code == 1


def test_rejected_submission_shows_the_api_error(tmp_path, capsys):
    fake = FakeApi(
        {
            ("POST", "/v1/pr-scans"): [
                (403, {"error": {"code": "comment_not_allowed", "message": "No comments"}})
            ]
        }
    )
    assert action.run(env(tmp_path), PULL_EVENT, fake, sleep=print) == 1
    assert "HTTP 403 comment_not_allowed: No comments" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"VERIFLOW_API_URL": ""}, "api-url is required"),
        ({"VERIFLOW_FAIL_ON": "always"}, "fail-on must be"),
        ({"VERIFLOW_COMMENT": "yes"}, "VERIFLOW_COMMENT must be true or false"),
        ({"VERIFLOW_CWES": "SQLi"}, "cwes must be CWE identifiers"),
        ({"VERIFLOW_CWE_MODE": "replace"}, "needs at least one CWE"),
        ({"VERIFLOW_API_TOKEN": ""}, "id-token: write"),
    ],
)
def test_configuration_errors(tmp_path, change, message, capsys):
    assert action.run(env(tmp_path, **change), PULL_EVENT, api(), sleep=print) == 1
    assert message in capsys.readouterr().out


def test_tokens_are_masked(tmp_path, capsys):
    action.run(env(tmp_path), PULL_EVENT, api(), sleep=print)
    assert f"::add-mask::vfpr_{'a' * 43}" in capsys.readouterr().out


# Transport


class Opener:
    def __init__(self, answers):
        self.answers, self.requests = answers, []

    def open(self, request, timeout):
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


class Body:
    def __init__(self, status, payload):
        self.status, self.payload = status, payload

    def read(self):
        return json.dumps(self.payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_oidc_token_request():
    opener = Opener([Body(200, {"value": "jwt-value"})])
    value = action.oidc_token(
        {
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://gh/id?api-version=2.0",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "s",
        },
        "veriflow",
        opener,
    )
    assert value == "jwt-value"
    assert opener.requests[0].full_url == "https://gh/id?api-version=2.0&audience=veriflow"
    assert opener.requests[0].get_header("Authorization") == "Bearer s"


def test_http_retries_server_errors_and_refuses_plain_http():
    import io
    import urllib.error

    busy = urllib.error.HTTPError("u", 503, "busy", {"Retry-After": "2"}, io.BytesIO(b"{}"))
    opener = Opener([busy, Body(200, {"ok": True})])
    waits = []
    http = action.Http("https://veriflow.example.com", "t", waits.append, opener)
    assert http.call("GET", "/v1/health") == (200, {"ok": True}) and waits == [2]
    with pytest.raises(action.ActionError, match="HTTPS"):
        action.Http("http://veriflow.example.com", "t")
    action.Http("http://127.0.0.1:8080", "t")


# End to end: the action script against a live API, a worker and a fake GitHub


@pytest.fixture
def live(comment_api):  # noqa: F811
    svc, app, token, fake = comment_api()
    svc.start()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}", token, fake
    server.should_exit = True
    thread.join(10)


def test_end_to_end_in_process(tmp_path, live):
    base, token, fake = live
    variables = env(
        tmp_path,
        VERIFLOW_API_URL=base,
        VERIFLOW_API_TOKEN=token,
        VERIFLOW_POLL_START_SECONDS="0.2",
    )
    assert action.run(variables, PULL_EVENT) == 0
    out = outputs(tmp_path)
    assert out["state"] == "completed" and out["comment-url"]
    [comment] = fake.comments
    assert comment["body"].startswith(marker("github.com/octo/app", 7))


@pytest.mark.skipif(
    not (Path("/usr/bin/python3").exists() and shutil.which("/usr/bin/python3")),
    reason="needs a system python3 to run the action script outside the project environment",
)
def test_end_to_end_with_the_system_python(tmp_path, live):
    version = subprocess.run(
        ["/usr/bin/python3", "-c", "import sys; print(sys.version_info[:2])"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    base, token, fake = live
    event = tmp_path / "event.json"
    event.write_text(json.dumps(PULL_EVENT))
    variables = env(
        tmp_path,
        VERIFLOW_API_URL=base,
        VERIFLOW_API_TOKEN=token,
        VERIFLOW_POLL_START_SECONDS="0.2",
        GITHUB_EVENT_PATH=str(event),
        PATH="/usr/bin:/bin",
    )
    done = subprocess.run(
        ["/usr/bin/python3", "-I", str(SCRIPT)],
        env=variables,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, (version, done.stdout, done.stderr)
    assert outputs(tmp_path)["state"] == "completed" and len(fake.comments) == 1


def test_examples_use_only_declared_inputs_and_never_check_out():
    import re

    declared = set(
        re.findall(
            r"^  ([a-z-]+):\n    description:", (SCRIPT.parent / "action.yml").read_text(), re.M
        )
    )
    assert {"api-url", "api-token", "cwes", "fail-on"} <= declared
    for example in (SCRIPT.parent / "examples").glob("*.yml"):
        text = example.read_text()
        block = text.split("with:", 1)[1]
        used = set(re.findall(r"^          ([a-z-]+):", block, re.M))
        assert used and used <= declared, example.name
        assert "actions/checkout" not in text.replace("No actions/checkout", "").replace(
            "add actions/checkout", ""
        ), example.name
        assert "id-token: write" in text
