import json

import pytest
from sqlalchemy import func, select
from test_pr_scan import JAVA, change, joern_home, scan  # noqa: F401
from test_pr_scan_api import URL, call, wait_final
from test_pr_scan_api import api as api_fixture  # noqa: F401
from test_triage import FakeAdapter, policy

from veriflow import joern_claims
from veriflow.models import ModelConfig, Usage, evidence_text, parse_openai_response, request_body
from veriflow.persistence import TriageCache, TriageCall
from veriflow.triage import counted_requests, usage_cost

CHANGED = [change("LookupController.java")]


def cached(**changes):
    return {"verdict_cache": True, **changes}


def test_unchanged_flow_in_a_new_push_makes_no_call(store, tmp_path, joern_home):  # noqa: F811
    adapter = FakeAdapter()
    first, _ = scan(store, tmp_path, joern_home, CHANGED, adapter, name="one", opts=cached())
    # Another file changes in the second push; the flow's evidence stays the same.
    source = {**JAVA, "Other.java": b"class Other {}\n"}
    second, _ = scan(
        store, tmp_path, joern_home, CHANGED, adapter, name="two", source=source, opts=cached()
    )
    assert adapter.calls == 1
    [row] = second["candidates"]
    original = first["candidates"][0]["triage"]
    assert (
        row["triage"]["source"] == "cache" and row["triage"]["cached_from"] == original["call_id"]
    )
    assert row["triage"]["state"] == original["state"]
    assert row["triage"]["charged_micro_usd"] == 0
    assert second["llm"]["cache_hits"] == 1 and second["llm"]["triage_calls"] == 0
    with store.transaction() as session:
        assert counted_requests(session, second["veriflow_run_id"]) == 0
        assert session.query(TriageCache).count() == 1


def test_cache_is_off_unless_requested(store, tmp_path, joern_home):  # noqa: F811
    adapter = FakeAdapter()
    scan(store, tmp_path, joern_home, CHANGED, adapter, name="one")
    scan(store, tmp_path, joern_home, CHANGED, adapter, name="two")
    assert adapter.calls == 2
    with store.transaction() as session:
        assert session.query(TriageCache).count() == 0


def test_cached_decision_is_gated_again(store, tmp_path, joern_home, monkeypatch):  # noqa: F811
    adapter = FakeAdapter()
    gated = []
    real = joern_claims.assess_review_evidence

    def gate(bundle, decision, policy_name, store_):
        gated.append(decision.verdict)
        report = real(bundle, decision, policy_name, store_)
        if len(gated) == 2:
            return {**report, "passed": False, "status": "rejected_on_reuse"}
        return {**report, "passed": True, "status": "passed"}

    monkeypatch.setattr(joern_claims, "assess_review_evidence", gate)
    first, _ = scan(store, tmp_path, joern_home, CHANGED, adapter, name="one", opts=cached())
    second, _ = scan(store, tmp_path, joern_home, CHANGED, adapter, name="two", opts=cached())
    assert gated == ["needs_review", "needs_review"] and adapter.calls == 1
    assert first["candidates"][0]["triage"]["state"] == "completed"
    reused = second["candidates"][0]["triage"]
    assert reused["source"] == "cache" and reused["state"] == "evidence_rejected"
    assert reused["disposition"] == "abstain" and reused["gate"]["status"] == "rejected_on_reuse"


def test_moved_excerpt_is_a_miss(store, tmp_path, joern_home):  # noqa: F811
    adapter = FakeAdapter()
    scan(store, tmp_path, joern_home, CHANGED, adapter, name="one", opts=cached())
    moved = {**JAVA, "LookupRepository.java": b"// moved\n" + JAVA["LookupRepository.java"]}
    scan(store, tmp_path, joern_home, CHANGED, adapter, name="two", source=moved, opts=cached())
    assert adapter.calls == 2


def test_changed_model_config_is_a_miss(store, tmp_path, joern_home):  # noqa: F811
    from test_pr_scan import config, github

    from veriflow.csv_pipeline import PipelineOptions
    from veriflow.pr_scan import scan_pull_request

    adapter = FakeAdapter()
    scan(store, tmp_path, joern_home, CHANGED, adapter, name="one", opts=cached())
    other = PipelineOptions(
        config=policy(max_output_tokens=2048),
        adapter=adapter,
        joern_home=joern_home.path,
        verdict_cache=True,
    )
    scan_pull_request(
        store,
        URL,
        config(),
        other,
        tmp_path / "two",
        client=github(CHANGED),
        environ={"GITHUB_COM_PAT": "ghp_SyntheticTokenValue0123456789"},
        echo=lambda line: None,
    )
    assert adapter.calls == 2


def test_hit_needs_no_budget_and_no_request_allowance(store, tmp_path, joern_home):  # noqa: F811
    adapter = FakeAdapter()
    scan(store, tmp_path, joern_home, CHANGED, adapter, name="one", opts=cached())
    second, _ = scan(
        store,
        tmp_path,
        joern_home,
        CHANGED,
        adapter,
        name="two",
        opts=cached(unmetered=False, budget_micro_usd=0, max_requests=0),
    )
    assert adapter.calls == 1 and second["candidates"][0]["triage"]["source"] == "cache"


def test_charges_reconcile_with_the_ledger(store, tmp_path, joern_home):  # noqa: F811
    result, _ = scan(store, tmp_path, joern_home, CHANGED, FakeAdapter(), opts=cached())
    with store.transaction() as session:
        ledger = session.scalar(
            select(func.coalesce(func.sum(TriageCall.charged_micro_usd), 0)).where(
                TriageCall.run_id == result["veriflow_run_id"]
            )
        )
    assert result["llm"]["triage_charged_micro_usd"] == ledger
    assert (
        result["llm"]["charged_micro_usd"] == ledger + result["llm"]["discovery_charged_micro_usd"]
    )
    assert ledger == (100 * 1000 + 20 * 2000 + 999) // 1000


# Prompt caching and cache-token pricing


def anthropic(**changes):
    return ModelConfig(
        provider="anthropic",
        model="m",
        endpoint="https://api.anthropic.com/v1/messages",
        allowed_endpoint_hosts=["api.anthropic.com"],
        allow_source_transmission=True,
        input_micro_usd_per_1k=3000,
        output_micro_usd_per_1k=15000,
        **changes,
    )


def openai(**changes):
    return ModelConfig(
        provider="openai",
        model="m",
        endpoint="https://api.openai.com/v1/responses",
        allowed_endpoint_hosts=["api.openai.com"],
        allow_source_transmission=True,
        input_micro_usd_per_1k=1000,
        output_micro_usd_per_1k=4000,
        **changes,
    )


BUNDLE = {"rule_id": "r", "engine_id": "llm_discovery", "snippets": []}


def test_unset_cache_fields_do_not_change_config_dumps():
    assert "prompt_cache" not in policy().model_dump()
    assert "cache_read_micro_usd_per_1k" not in openai().model_dump()
    assert openai(prompt_cache=True, cache_read_micro_usd_per_1k=250).model_dump()["prompt_cache"]


@pytest.mark.parametrize(
    "changes",
    [
        {"prompt_cache": True},
        {"prompt_cache": True, "cache_read_micro_usd_per_1k": 300},
    ],
)
def test_anthropic_prompt_cache_needs_both_prices(changes):
    with pytest.raises(ValueError, match="cache read"):
        anthropic(**changes)


def test_prompt_cache_puts_requirements_first_and_marks_anthropic_breakpoints():
    config = anthropic(
        prompt_cache=True, cache_read_micro_usd_per_1k=300, cache_write_micro_usd_per_1k=3750
    )
    body = request_body(BUNDLE, config)
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    first, second = body["messages"][0]["content"]
    assert first["text"].startswith('{"requirements":') and "cache_control" in first
    assert "cache_control" not in second
    joined = first["text"] + second["text"]
    assert json.loads(joined) == json.loads(
        evidence_text(BUNDLE, json.loads(joined)["requirements"], config)
    )
    assert request_body(BUNDLE, openai(prompt_cache=True, cache_read_micro_usd_per_1k=250))[
        "input"
    ].startswith('{"requirements":')
    assert request_body(BUNDLE, openai())["input"].startswith('{"bundle":')


def test_cache_token_pricing():
    usage = Usage(input_tokens=1000, output_tokens=100, cached_input_tokens=800)
    assert usage_cost(usage, openai()) == (1000 * 1000 + 100 * 4000 + 999) // 1000
    priced = openai(prompt_cache=True, cache_read_micro_usd_per_1k=250)
    assert usage_cost(usage, priced) == (200 * 1000 + 800 * 250 + 100 * 4000 + 999) // 1000
    written = Usage(
        input_tokens=50, output_tokens=10, cached_input_tokens=900, cache_write_tokens=40
    )
    assert usage_cost(written, anthropic()) is None
    full = anthropic(
        prompt_cache=True, cache_read_micro_usd_per_1k=300, cache_write_micro_usd_per_1k=3750
    )
    assert (
        usage_cost(written, full) == (50 * 3000 + 900 * 300 + 40 * 3750 + 10 * 15000 + 999) // 1000
    )


def test_openai_cached_tokens_are_reported():
    raw = json.dumps(
        {
            "status": "completed",
            "usage": {
                "input_tokens": 1200,
                "output_tokens": 30,
                "input_tokens_details": {"cached_tokens": 1024},
            },
            "output": [],
        }
    )
    usage = parse_openai_response(raw).usage
    assert usage.cached_input_tokens == 1024 and usage.input_tokens == 1200


# Usage view


def test_usage_by_token_and_day(api_fixture):  # noqa: F811
    svc, app, token, _, adapter = api_fixture()
    first = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "wait_seconds": 30})[2]
    second = call(app, "POST", f"/v1/pr-scans/{first['run_id']}/rescan", token)[2]
    wait_final(svc, second["run_id"])
    status, _, body = call(app, "GET", "/v1/usage", token)
    assert status == 200
    totals = body["totals"]
    assert totals["runs"] == 2 and totals["reused_runs"] == 1
    assert totals["triage_calls"] == 1 and totals["input_tokens"] == 100
    assert totals["charged_micro_usd"] == first["result"]["llm"]["charged_micro_usd"]
    assert len(body["days"]) == 1 and body["unreadable_results"] == 0
    assert call(app, "GET", "/v1/usage?from=2026-13-01", token)[0] == 422
    assert call(app, "GET", "/v1/usage?from=2026-01-01&to=2026-12-31", token)[0] == 422
