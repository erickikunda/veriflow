import json
import os
import re
from pathlib import Path

import pytest
from test_github_pr import FakeGitHub, Response
from test_pr_scan import change, github, joern_home  # noqa: F401
from test_pr_scan_api import URL, call
from test_pr_scan_api import config as api_config
from test_triage import FakeAdapter, policy

from veriflow import pr_scan_service
from veriflow.csv_pipeline import PipelineOptions
from veriflow.domain import VeriFlowError
from veriflow.models import Decision, Reply, Usage, request_body
from veriflow.persistence import PrScanRequest
from veriflow.pr_comment import marker, publish, render, safe_text
from veriflow.pr_scan_api import create_app
from veriflow.pr_scan_config import PrScanConfig
from veriflow.pr_scan_service import Service, create_token

GOLDEN = Path(__file__).parent / "fixtures" / "pr-comment"
REPO = "github.com/octo/app"
API = "https://api.github.com/repos/octo/app"


def candidate(n, assessment="needs_review", state="completed", **extra):
    return {
        "candidate_id": f"c{n}",
        "cwe": "CWE-89",
        "path": f"src/File{n}.java",
        "line": 10 + n,
        "origin": "joern",
        "relevance": "in_diff",
        "triage": {
            "state": state,
            "source": "model",
            "model_assessment_unverified": assessment,
            "model_confidence_unverified": "medium",
            "explanation_unverified": f"Explanation {n}",
            "counterevidence_unverified": "",
            "evidence_ids": ["E1"],
            "gate": {"status": "passed" if state == "completed" else "rejected"},
        },
        **extra,
    }


def result(candidates=(), state="completed", **extra):
    return {
        "state": state,
        "pull_request": {"repository": REPO, "number": 7, "head_sha": "a" * 40},
        "cwes": {"effective": ["CWE-89"], "unsupported": []},
        "candidates": list(candidates),
        "coverage_gaps": [],
        "llm": {"discovery_calls": 0, "triage_calls": len(candidates), "cache_hits": 0},
        **extra,
    }


# Rendering


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("ping @octocat now", r"ping `@octocat` now"),
        ("see #12 and octo/app#3", r"see `#12` and `octo/app#3`"),
        ("go https://evil.example/x?y=1", r"go `https://evil.example/x?y=1`"),
        ("<script>alert(1)</script>", r"&lt;script&gt;alert\(1\)&lt;/script&gt;"),
        ("![img](https://x/y.png)", r"\!\[img\]\(`https://x/y.png)`"),
        ("a | b", r"a \| b"),
        ("commit deadbeef1 here", r"commit `deadbeef1` here"),
        ("line\n\nbreak", "line break"),
        ("`code` js:alert", r"\`code\` js:alert"),
    ],
)
def test_untrusted_text_is_inert(raw, expected):
    assert safe_text(raw, 2000) == expected


def test_untrusted_text_is_bounded():
    assert len(safe_text("x" * 5000, 2000)) == 2000 and safe_text("x" * 5000, 2000).endswith("…")
    assert safe_text("", 10) == "—" and safe_text(None, 10) == "—"


def test_gate_abstention_hides_model_text():
    rejected = candidate(1, state="evidence_rejected")
    rejected["triage"]["explanation_unverified"] = "SECRET MODEL TEXT"
    body = render(result([rejected]), "run-1")
    assert "abstained (evidence gate)" in body and "SECRET MODEL TEXT" not in body
    [row] = [line for line in body.splitlines() if "abstained (evidence gate)" in line]
    assert "medium" not in row


def test_rows_order_needs_review_first_and_marker_first():
    rows = [
        candidate(1, "likely_false_positive"),
        candidate(2, "needs_review"),
        candidate(3, state="evidence_rejected"),
    ]
    body = render(result(rows), "run-1")
    assert body.splitlines()[0] == marker(REPO, 7)
    table = [line for line in body.splitlines() if line.startswith("| CWE\\-89")]
    assert [re.search(r"File(\d)", line).group(1) for line in table] == ["2", "1", "3"]
    assert "[src/File2.java:12](https://github.com/octo/app/blob/" + "a" * 40 in body


def test_long_tables_are_cut_with_a_count():
    rows = [candidate(n) for n in range(400)]
    for row in rows:
        row["triage"]["explanation_unverified"] = "y " * 900
    body = render(result(rows), "run-1")
    assert len(body) <= 60_000
    assert re.search(r"\n(\d+) more triaged candidates are in the full result\.", body)


@pytest.mark.parametrize(
    ("name", "document"),
    [
        ("zero-candidates", result()),
        (
            "no-supported-cwe",
            result(
                state="no_supported_cwe",
                cwes={"effective": ["CWE-1336"], "unsupported": ["CWE-1336"]},
            ),
        ),
        (
            "mixed",
            result(
                [
                    candidate(1),
                    candidate(2, "likely_false_positive"),
                    candidate(3, state="evidence_rejected"),
                    {
                        **candidate(4),
                        "triage": {"state": "not_requested", "reason": "outside_diff"},
                    },
                    {**candidate(5), "triage": {"state": "duplicate", "duplicate_of": "c1"}},
                ],
                state="completed_with_gaps",
                coverage_gaps=[{"kind": "unsupported_cwe", "cwe": "CWE-1336"}],
            ),
        ),
        ("failed", result(state="failed", failure={"step": "acquire", "error": "GitHub @team"})),
    ],
)
def test_golden_bodies(name, document):
    body = render(document, "run-1")
    path = GOLDEN / f"{name}.md"
    if os.environ.get("VERIFLOW_WRITE_GOLDEN") == "1":
        path.parent.mkdir(exist_ok=True)
        path.write_text(body)
    assert body == path.read_text(), "review, then rerun with VERIFLOW_WRITE_GOLDEN=1"


def test_result_without_pull_request_is_refused():
    with pytest.raises(VeriFlowError, match="no pull request"):
        render({"state": "failed"}, "r")


# Publication


class CommentGitHub(FakeGitHub):
    """The comment endpoints of one pull request, with failure injection."""

    def __init__(self, routes=None, login="veriflow-bot"):
        super().__init__(routes or {})
        self.login, self.comments, self.next_id, self.writes = login, [], 100, []
        self.fail = {}

    def add(self, login, body):
        self.next_id += 1
        self.comments.append(
            {
                "id": self.next_id,
                "user": {"login": login},
                "body": body,
                "html_url": f"https://github.com/octo/app/pull/7#c{self.next_id}",
            }
        )
        return self.comments[-1]

    def send(self, method, url, headers, data, limit, timeout):
        self.calls.append((url, dict(headers)))
        injected = self.fail.get(method)
        if injected:
            outcome = injected.pop(0)
            if not injected:
                del self.fail[method]
            if outcome == "lost":
                # The write happened, but the response never arrived.
                self.writes.append(method)
                self.add(self.login, json.loads(data)["body"])
                raise VeriFlowError("GitHub host is not reachable")
            return outcome
        if method == "GET" and url == "https://api.github.com/user":
            return Response(200, {}, json.dumps({"login": self.login}).encode())
        if method == "GET" and "/issues/7/comments" in url:
            page = int(url.rsplit("page=", 1)[1])
            items = self.comments[(page - 1) * 100 : page * 100]
            return Response(200, {}, json.dumps(items).encode())
        if "/issues/comments/" in url:
            number = int(url.rsplit("/", 1)[1])
            found = next((c for c in self.comments if c["id"] == number), None)
            if found is None:
                return Response(404, {}, b"")
            if method == "PATCH":
                self.writes.append(method)
                found["body"] = json.loads(data)["body"]
            return Response(200, {}, json.dumps(found).encode())
        if method == "POST" and url.endswith("/issues/7/comments"):
            self.writes.append(method)
            created = self.add(self.login, json.loads(data)["body"])
            return Response(201, {}, json.dumps(created).encode())
        return self.get(url, headers, limit, timeout)


def host_and_limits():
    cfg = api_config()
    return cfg.host("github.com"), cfg.limits


def test_publish_creates_then_edits_and_ignores_other_authors():
    fake = CommentGitHub()
    host, limits = host_and_limits()
    body = marker(REPO, 7) + "\nfirst"
    fake.add("mallory", body)
    action, first, _ = publish(fake, host, "ghp_t0123456789", limits, REPO, 7, body)
    assert action == "posted" and first != fake.comments[0]["id"]
    action, second, url = publish(fake, host, "ghp_t0123456789", limits, REPO, 7, body + "!")
    assert (action, second) == ("updated", first) and url.endswith(f"#c{first}")
    assert fake.comments[0]["body"] == body  # Another author's copy is never edited.
    assert fake.writes == ["POST", "PATCH"]


def test_lost_create_response_never_makes_a_second_comment():
    fake = CommentGitHub()
    fake.fail["POST"] = ["lost"]
    host, limits = host_and_limits()
    body = marker(REPO, 7) + "\nx"
    with pytest.raises(VeriFlowError, match="not reachable"):
        publish(fake, host, "ghp_t0123456789", limits, REPO, 7, body)
    action, _, _ = publish(fake, host, "ghp_t0123456789", limits, REPO, 7, body)
    assert action == "updated" and len(fake.comments) == 1


def test_publish_without_write_permission():
    fake = CommentGitHub()
    fake.fail["POST"] = [Response(403, {}, b"")]
    host, limits = host_and_limits()
    with pytest.raises(VeriFlowError, match="may not write"):
        publish(fake, host, "ghp_t0123456789", limits, REPO, 7, marker(REPO, 7))


# Service flow


@pytest.fixture
def comment_api(store, joern_home, monkeypatch):  # noqa: F811
    monkeypatch.setattr(pr_scan_service, "sleep", lambda seconds: None)
    made = []

    def build(enabled=True, may_comment=True, adapter=None):
        base = github([change("LookupController.java")])
        fake = CommentGitHub(base.routes)
        document = json.loads(api_config().model_dump_json())
        document["hosts"][0]["comments_enabled"] = enabled
        cfg = PrScanConfig.model_validate_json(json.dumps(document))
        options = PipelineOptions(
            config=policy(),
            adapter=adapter or FakeAdapter(),
            joern_home=joern_home.path,
            unmetered=False,
            budget_micro_usd=1_000_000,
        )
        svc = Service(
            store,
            cfg,
            client_factory=lambda host: fake,
            environ={"GITHUB_COM_PAT": "ghp_SyntheticTokenValue0123456789"},
            options=options,
        )
        store.initialize()
        svc.root.mkdir(exist_ok=True)
        made.append(svc)
        token = create_token(store, "ci", ["github.com/octo/*"], may_comment=may_comment)["token"]
        return svc, create_app(svc), token, fake

    yield build
    for svc in made:
        svc.stop(timeout=5)


def run_queued(svc):
    while (claimed := svc._claim()) is not None:
        svc.run_one(*claimed)


def test_comment_needs_host_and_token_permission(comment_api):
    svc, app, token, fake = comment_api(enabled=False)
    status, _, body = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "comment": True})
    assert status == 403 and body["error"]["code"] == "comment_not_allowed"
    svc, app, token, fake = comment_api(may_comment=False)
    status, _, body = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "comment": True})
    assert status == 403 and "token" in body["error"]["message"]


def test_scan_posts_then_updates_one_comment(comment_api):
    adapter = FakeAdapter(
        Reply(
            status="completed",
            decision=Decision(
                verdict="needs_review",
                rationale="Review E1; ping @team at https://x.example",
                evidence_ids=["E1"],
                counterevidence="",
                confidence="high",
            ),
            usage=Usage(input_tokens=100, output_tokens=20),
        )
    )
    svc, app, token, fake = comment_api(adapter=adapter)
    first = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "comment": True})[2]
    assert call(app, "GET", f"/v1/pr-scans/{first['run_id']}/comment", token)[2]["state"] == (
        "pending"
    )
    run_queued(svc)
    state = call(app, "GET", f"/v1/pr-scans/{first['run_id']}/comment", token)[2]
    assert state["state"] == "posted" and state["url"]
    [comment] = fake.comments
    assert comment["body"].startswith(marker(REPO, 7))
    result = call(app, "GET", f"/v1/pr-scans/{first['run_id']}/result", token)[2]
    triage = result["candidates"][0]["triage"]
    assert triage["model_confidence_unverified"] == "high"
    # The Spring review gate rejects this reply's citations, so its text stays out.
    assert triage["state"] == "evidence_rejected"
    assert "abstained (evidence gate)" in comment["body"] and "@team" not in comment["body"]
    second = call(app, "POST", f"/v1/pr-scans/{first['run_id']}/rescan", token)[2]
    run_queued(svc)
    state = call(app, "GET", f"/v1/pr-scans/{second['run_id']}/comment", token)[2]
    assert state["state"] == "updated" and len(fake.comments) == 1
    assert "Reused the finished result" in fake.comments[0]["body"]
    # The older run posting again must not replace the newer run's comment.
    refreshed = call(app, "POST", f"/v1/pr-scans/{first['run_id']}/comment", token)[2]
    assert refreshed["state"] == "skipped_newer_run"
    summary = call(app, "GET", f"/v1/pr-scans/{second['run_id']}/summary", token)
    assert summary[0] == 200 and summary[1]["content-disposition"].startswith("attachment;")
    assert summary[2].decode().startswith(marker(REPO, 7))


def test_comment_failure_keeps_the_result(comment_api):
    svc, app, token, fake = comment_api()
    fake.fail["POST"] = [Response(403, {}, b"")]
    run_id = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "comment": True})[2]["run_id"]
    run_queued(svc)
    view = call(app, "GET", f"/v1/pr-scans/{run_id}", token)[2]
    assert view["state"] == "completed" and view["comment_state"] == "failed"
    assert call(app, "GET", f"/v1/pr-scans/{run_id}/result", token)[0] == 200
    events = call(app, "GET", f"/v1/pr-scans/{run_id}/events", token)[2]["events"]
    assert events[-1]["kind"] == "comment_failed" and "may not write" in events[-1]["data"]["error"]


def test_transient_failures_are_retried(comment_api):
    svc, app, token, fake = comment_api()
    fake.fail["POST"] = [Response(502, {}, b""), Response(429, {"retry-after": "1"}, b"")]
    run_id = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "comment": True})[2]["run_id"]
    run_queued(svc)
    assert svc.comment(run_id, None)["state"] == "posted" and len(fake.comments) == 1


def test_cancelled_run_posts_nothing(comment_api):
    svc, app, token, fake = comment_api()
    run_id = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "comment": True})[2]["run_id"]
    with svc.store.transaction() as session:
        session.get(PrScanRequest, run_id).cancel_requested = True
    run_queued(svc)
    assert svc.comment(run_id, None)["state"] == "skipped_cancelled" and fake.comments == []
    assert call(app, "POST", f"/v1/pr-scans/{run_id}/comment", token)[0] == 409


def test_live_schema_requires_a_confidence_level():
    from veriflow.models import ModelConfig

    live = ModelConfig(
        provider="openai",
        model="m",
        endpoint="https://api.openai.com/v1/responses",
        allowed_endpoint_hosts=["api.openai.com"],
        allow_source_transmission=True,
        input_micro_usd_per_1k=1,
        output_micro_usd_per_1k=1,
    )
    body = request_body({"rule_id": "r", "engine_id": "llm_discovery"}, live)
    schema = body["text"]["format"]["schema"]
    assert "confidence" in schema["required"]
    assert schema["properties"]["confidence"]["enum"] == ["low", "medium", "high"]
    legacy = Decision.model_validate(
        {"verdict": "abstain", "rationale": "r", "evidence_ids": [], "counterevidence": ""}
    )
    assert legacy.confidence is None
    with pytest.raises(ValueError):
        Decision.model_validate(
            {
                "verdict": "abstain",
                "rationale": "r",
                "evidence_ids": [],
                "counterevidence": "",
                "confidence": "certain",
            }
        )
