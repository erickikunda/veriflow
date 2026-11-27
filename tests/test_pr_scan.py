import json
import re
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from test_github_pr import HEAD, FakeGitHub, Response, pull_doc, tarball
from test_triage import FakeAdapter, policy
from typer.testing import CliRunner

from veriflow import joern, pr_scan
from veriflow.cli import app
from veriflow.csv_pipeline import PipelineOptions
from veriflow.domain import VeriFlowError
from veriflow.llm_discovery import DiscoveryOptions
from veriflow.persistence import Candidate, ScanAttempt, TriageCall
from veriflow.pr_scan import ChangeIndex, deduplicate, scan_pull_request, triage_plan
from veriflow.pr_scan_config import PrScanConfig

FIXTURES = Path(__file__).parent / "fixtures"
FLOW = json.loads((FIXTURES / "joern-spring-evidence/native-flow.json").read_text())
JAVA = {p.name: p.read_bytes() for p in (FIXTURES / "joern-java/vulnerable").glob("*.java")}
URL = "https://github.com/octo/app/pull/7"
API = "https://api.github.com/repos/octo/app"
ARCHIVE = "https://codeload.github.com/octo/app/tar.gz/x"
ENV = {"GITHUB_COM_PAT": "ghp_SyntheticTokenValue0123456789"}


def change(path, patch="@@ -5,1 +5,1 @@\n-old\n+new", status="modified"):
    return {"filename": path, "status": status, "patch": patch}


def github(files, source=None):
    return FakeGitHub(
        {
            f"{API}/pulls/7": pull_doc(changed=len(files)),
            f"{API}/pulls/7/files?per_page=100&page=1": files,
            f"{API}/tarball/{HEAD}": Response(302, {"location": ARCHIVE}, b""),
            ARCHIVE: tarball(source or JAVA),
        }
    )


def config(defaults=("CWE-89",)):
    return PrScanConfig.model_validate_json(
        json.dumps(
            {
                "schema_version": "1",
                "default_cwes": list(defaults),
                "hosts": [
                    {
                        "web_host": "github.com",
                        "token_env": "GITHUB_COM_PAT",
                        "classification": "synthetic",
                    }
                ],
            }
        )
    )


@pytest.fixture
def joern_home(tmp_path, monkeypatch):
    home = tmp_path / "tools"
    (home / "lib").mkdir(parents=True)
    (home / "lib" / f"io.joern.joern-cli-{joern.VERSION}.jar").touch()
    builds = []

    def fake(command, root, name, timeout):
        if name == "prepare":
            builds.append(command)
            Path(command[command.index("--output") + 1]).write_bytes(b"synthetic cpg")
        if name == "analyze":
            analyses.append(root)
            query = (root / "query.sc").read_text()
            rule = re.search(r'"rule_id" -> "([^"]+)"', query)
            (root / "flows.json").write_text(
                json.dumps({**FLOW, **({"rule_id": rule.group(1)} if rule else {})})
            )
        if name == "batch_analyze":
            if batch_hooks.get("fail"):
                raise joern.VeriFlowError("Joern batch_analyze exited 1")
            out = Path(next(a for a in command if a.startswith("outDir=")).removeprefix("outDir="))
            rules = re.findall(r'"rule_id" -> "([^"]+)"', (root / "batch.sc").read_text())
            batches.append(rules)
            for position, rule in enumerate(rules):
                if position in batch_hooks.get("skip", ()):
                    continue
                (out / f"q{position}.json").write_text(json.dumps({**FLOW, "rule_id": rule}))

    analyses, batches, batch_hooks = [], [], {}
    monkeypatch.setattr(joern, "stage", fake)
    return SimpleNamespace(
        path=home, builds=builds, analyses=analyses, batches=batches, batch_hooks=batch_hooks
    )


def options(home, adapter=None, **changes):
    return PipelineOptions(
        config=policy(), adapter=adapter or FakeAdapter(), joern_home=home.path, **changes
    )


def scan(store, tmp_path, home, files, adapter=None, name="out", source=None, cfg=None, **kw):
    fake = github(files, source)
    result = scan_pull_request(
        store,
        URL,
        cfg or config(),
        options(home, adapter, **kw.pop("opts", {})),
        tmp_path / name,
        client=fake,
        environ=ENV,
        echo=lambda line: None,
        **kw,
    )
    return result, fake


def test_candidate_in_diff_is_triaged_and_result_written(store, tmp_path, joern_home):
    adapter = FakeAdapter()
    result, _ = scan(store, tmp_path, joern_home, [change("LookupController.java")], adapter)
    assert result["state"] == "completed", result.get("failure")
    assert result["pull_request"]["head_sha"] == HEAD
    assert result["cwes"]["effective"] == ["CWE-89"] and result["cwes"]["unsupported"] == []
    assert [(p["language"], p["discovery_profile"]) for p in result["profiles"]] == [
        ("java", "default")
    ]
    [candidate] = result["candidates"]
    assert candidate["origin"] == "joern" and candidate["cwe"] == "CWE-89"
    assert candidate["relevance"] == "in_diff"
    assert candidate["path"] == "LookupRepository.java" and candidate["line"] == 6
    assert len(candidate["locations"]) == 6 and candidate["location_key"]
    triage = candidate["triage"]
    assert triage["source"] == "model" and triage["model_assessment_unverified"] == "needs_review"
    assert triage["model_confidence_unverified"] == "not_reported"
    assert triage["explanation_unverified"] == "Review E1"
    assert adapter.calls == 1 and result["llm"]["triage_calls"] == 1
    assert result["llm"]["input_tokens"] == 100 and result["llm"]["output_tokens"] == 20
    assert result["security_verdict"] == "not_adjudicated"
    assert result["reports"] and result["reports"][0]["report_id"]
    written = json.loads((tmp_path / "out" / "result.json").read_text())
    assert written == result
    assert (tmp_path / "out" / "reports" / "java-default" / "report.json").is_file()
    names = [stage["name"] for stage in result["stages"]]
    assert names[:3] == ["acquire", "import", "plan"] and "label" in names


def test_touching_a_flow_file_without_a_flow_line_is_touches_diff(store, tmp_path, joern_home):
    patch = "@@ -1,1 +1,1 @@\n-a\n+b"
    result, _ = scan(store, tmp_path, joern_home, [change("LookupService.java", patch)])
    assert result["candidates"][0]["relevance"] == "touches_diff"
    assert result["candidates"][0]["triage"]["source"] == "model"


def test_candidate_outside_diff_is_listed_not_triaged(store, tmp_path, joern_home):
    source = {**JAVA, "Other.java": b"class Other {}\n"}
    files = [change("Other.java", "@@ -0,0 +1 @@\n+class Other {}", "added")]
    adapter = FakeAdapter()
    result, _ = scan(store, tmp_path, joern_home, files, adapter, source=source)
    [candidate] = result["candidates"]
    assert candidate["relevance"] == "outside_diff"
    assert candidate["triage"] == {"state": "not_requested", "reason": "outside_diff"}
    assert adapter.calls == 0
    every, _ = scan(
        store, tmp_path, joern_home, files, adapter, name="all", source=source, triage_scope="all"
    )
    assert every["candidates"][0]["triage"]["source"] == "model" and adapter.calls == 1


def test_unsupported_cwe_is_reported_and_supported_ones_scan(store, tmp_path, joern_home):
    result, _ = scan(
        store, tmp_path, joern_home, [change("LookupController.java")], cwes=["cwe-1336"]
    )
    assert result["cwes"]["effective"] == ["CWE-89", "CWE-1336"]
    assert result["cwes"]["unsupported"] == ["CWE-1336"]
    assert result["state"] == "completed_with_gaps"
    assert {"kind": "unsupported_cwe", "cwe": "CWE-1336"} in result["coverage_gaps"]
    assert len(result["candidates"]) == 1


def test_replace_with_only_unsupported_cwes_scans_nothing(store, tmp_path, joern_home):
    adapter = FakeAdapter()
    result, _ = scan(
        store,
        tmp_path,
        joern_home,
        [change("LookupController.java")],
        adapter,
        cwes=["CWE-1336"],
        cwe_mode="replace",
    )
    assert result["state"] == "no_supported_cwe"
    assert result["profiles"] == [] and result["candidates"] == []
    assert joern_home.builds == [] and adapter.calls == 0


def test_cwe_without_a_java_profile_plans_no_java_scan(store, tmp_path, joern_home):
    result, _ = scan(
        store,
        tmp_path,
        joern_home,
        [change("LookupController.java")],
        cwes=["CWE-79"],
        cwe_mode="replace",
    )
    # CWE-79 is llm_only for Java; without --llm-discovery nothing scans it.
    assert result["profiles"] == [] and result["cwes"]["supported"] == ["CWE-79"]
    assert result["cwes"]["support"][0]["status"] == "llm_only"


def test_llm_duplicate_on_a_joern_sink_and_cwe_outside_set(
    store, tmp_path, joern_home, monkeypatch
):
    seen = {}

    def fake(store, attempt_id, discovery, changes, cwes, markers, skip):
        seen.update(cwes=cwes, paths=[c["path"] for c in changes], skip=skip)
        with store.transaction() as session:
            snapshot = session.get(ScanAttempt, attempt_id).report["snapshot_id"]
            for cwe, path, line in [
                ("CWE-89", "LookupRepository.java", 6),
                ("CWE-79", "LookupController.java", 5),
            ]:
                proposal = {
                    "cwe": cwe,
                    "locations": [
                        {"role": "primary", "path": path, "line": line, "end_line": line}
                    ],
                }
                session.add(
                    Candidate(
                        id=str(uuid4()),
                        attempt_id=attempt_id,
                        fingerprint=f"{cwe}-{path}".lower().ljust(64, "0")[:64],
                        evidence={
                            "rule_id": f"veriflow/llm-discovery/{cwe.lower()}",
                            "origin": "llm_discovery",
                            "cwe": cwe,
                            "message": "proposal",
                            "evidence": {
                                "snapshot_id": snapshot,
                                "path": path,
                                "line": line,
                                "end_line": line,
                            },
                            "llm_discovery": proposal,
                        },
                    )
                )
        return {"state": "completed", "candidate_rows_created": 2, "live_model_calls": 1}

    monkeypatch.setattr(pr_scan, "run_diff_discovery", fake)
    adapter = FakeAdapter()
    discovery = DiscoveryOptions(policy(), None, "pr-scan")
    result, _ = scan(
        store,
        tmp_path,
        joern_home,
        [change("LookupController.java")],
        adapter,
        opts={"discovery": discovery},
    )
    by_origin = {(c["origin"], c["cwe"]): c for c in result["candidates"]}
    joern_row = by_origin[("joern", "CWE-89")]
    duplicate = by_origin[("llm_discovery", "CWE-89")]
    assert duplicate["triage"] == {"state": "duplicate", "duplicate_of": joern_row["candidate_id"]}
    assert joern_row["duplicates"][0]["candidate_id"] == duplicate["candidate_id"]
    outside = by_origin[("llm_discovery", "CWE-79")]
    assert outside["triage"] == {"state": "not_requested", "reason": "outside_effective_cwes"}
    assert adapter.calls == 1
    assert result["llm"]["discovery_calls"] == 1
    assert result["llm"]["discovery"][0]["language"] == "java"
    assert seen == {"cwes": ["CWE-89"], "paths": ["LookupController.java"], "skip": True}


def test_stopped_budget_stays_visible(store, tmp_path, joern_home):
    adapter = FakeAdapter()
    result, _ = scan(
        store,
        tmp_path,
        joern_home,
        [change("LookupController.java")],
        adapter,
        opts={"unmetered": False, "budget_micro_usd": 0},
    )
    assert adapter.calls == 0
    [candidate] = result["candidates"]
    assert candidate["triage"]["state"] in {"budget_exhausted", "not_reached"}
    assert result["state"] == "completed_with_gaps"
    assert any(gap["kind"] == "triage_incomplete" for gap in result["coverage_gaps"])


def test_omitted_and_unparsed_files_are_gaps(store, tmp_path, joern_home):
    source = {**JAVA, "big.bin": b"x" * 10}
    files = [change("LookupController.java"), {"filename": "big.bin", "status": "added"}]
    result, _ = scan(store, tmp_path, joern_home, files, source=source)
    assert {"kind": "patch_not_parsed", "path": "big.bin", "state": "unavailable"} in result[
        "coverage_gaps"
    ]
    assert result["state"] == "completed_with_gaps"


def test_classification_not_allowed_fails_before_network(store, tmp_path, joern_home):
    cfg = config().model_copy(
        update={"hosts": [config().hosts[0].model_copy(update={"classification": "secret"})]}
    )
    fake = github([change("LookupController.java")])
    with pytest.raises(VeriFlowError, match="allowed_classifications"):
        scan_pull_request(
            store, URL, cfg, options(joern_home), tmp_path / "out", client=fake, environ=ENV
        )
    assert fake.calls == [] and not (tmp_path / "out").exists()


def test_bad_cwe_fails_before_network(store, tmp_path, joern_home):
    fake = github([change("LookupController.java")])
    with pytest.raises(VeriFlowError, match=r"cwes\[0\]"):
        scan_pull_request(
            store, URL, config(), options(joern_home), tmp_path / "o", cwes=["x"], client=fake
        )
    assert fake.calls == []


def test_acquisition_failure_is_a_failed_result(store, tmp_path, joern_home):
    fake = github([change("LookupController.java")])
    fake.routes[f"{API}/pulls/7"] = Response(404, {}, b"")
    result = scan_pull_request(
        store,
        URL,
        config(),
        options(joern_home),
        tmp_path / "out",
        client=fake,
        environ=ENV,
        echo=lambda line: None,
    )
    assert result["state"] == "failed" and result["failure"]["step"] == "acquire"
    assert "not found" in result["failure"]["error"]
    assert json.loads((tmp_path / "out" / "result.json").read_text())["state"] == "failed"


def test_repeat_scan_is_a_new_run_with_new_calls_until_the_verdict_cache(
    store, tmp_path, joern_home
):
    adapter = FakeAdapter()
    files = [change("LookupController.java")]
    scan(store, tmp_path, joern_home, files, adapter, name="one")
    second, _ = scan(store, tmp_path, joern_home, files, adapter, name="two")
    # A new acquisition is a new run; P07 adds the cross-run verdict cache.
    assert second["state"] == "completed", second.get("failure")
    assert adapter.calls == 2
    with store.transaction() as session:
        assert session.query(TriageCall).count() == 2


# Pure helpers


def row(fingerprint, origin="joern", key="k", sink="s", cwe="CWE-89", relevance="in_diff"):
    return {
        "candidate_id": fingerprint,
        "attempt_id": "a",
        "fingerprint": fingerprint,
        "origin": origin,
        "rule_id": "r",
        "cwe": cwe,
        "location_key": key,
        "sink_key": sink,
        "relevance": relevance,
        "duplicates": [],
    }


def test_deduplicate_keeps_distinct_flows_to_one_sink_apart():
    rows = [
        row("1", key="flow-a"),
        row("2", key="flow-b"),
        row("3", origin="llm_discovery", key="x"),
    ]
    leaders, duplicates = deduplicate(rows)
    # Two Joern flows with different sources share a sink but never a decision.
    assert [r["fingerprint"] for r in leaders] == ["1", "2"]
    assert [r["fingerprint"] for r in duplicates] == ["3"]
    assert duplicates[0]["duplicate_of"] == "1"


def test_deduplicate_merges_identical_flows():
    leaders, duplicates = deduplicate([row("2"), row("1")])
    assert [r["fingerprint"] for r in leaders] == ["1"]
    assert leaders[0]["duplicates"][0]["fingerprint"] == "2"


def test_triage_plan_reasons():
    rows = [
        row("1"),
        row("2", relevance="outside_diff"),
        row("3", cwe="CWE-79"),
        row("4", relevance="touches_diff"),
    ]
    selected = triage_plan(rows, {"CWE-89"}, "relevant")
    assert selected == {"a": {"1", "4"}}
    assert rows[1]["skip_reason"] == "outside_diff" and rows[2]["skip_reason"] == (
        "outside_effective_cwes"
    )
    assert triage_plan([row("5", relevance="outside_diff")], {"CWE-89"}, "all") == {"a": {"5"}}


def test_change_index_relevance():
    pull = {
        "files": [
            {
                "path": "a.py",
                "status": "modified",
                "patch_state": "parsed",
                "ranges": {"added": [[3, 4]], "deleted_before": [[9, 9]], "hunks": []},
            },
            {"path": "b.py", "status": "modified", "patch_state": "unavailable", "ranges": None},
            {"path": "gone.py", "status": "removed", "patch_state": "parsed", "ranges": None},
        ]
    }
    index = ChangeIndex(pull)
    assert index.relevance([{"path": "a.py", "line": 4}]) == "in_diff"
    assert index.relevance([{"path": "a.py", "line": 9}]) == "in_diff"
    assert index.relevance([{"path": "a.py", "line": 5}]) == "touches_diff"
    assert index.relevance([{"path": "b.py", "line": 1}]) == "touches_diff"
    assert index.relevance([{"path": "gone.py", "line": 1}]) == "outside_diff"
    assert index.relevance([{"path": "c.py", "line": 1}, {"path": "a.py", "line": 3}]) == "in_diff"


def test_changed_languages_ignore_removed_and_unknown_files():
    pull = {
        "files": [
            {"path": "A.java", "status": "modified"},
            {"path": "x.py", "status": "removed"},
            {"path": "README.md", "status": "added"},
            {"path": "lib.KT", "status": "added"},
        ]
    }
    assert pr_scan.changed_languages(pull) == ["java", "kotlin"]


def test_cli_rejects_unknown_host_before_network(tmp_path):
    path = tmp_path / "pr-scan.json"
    path.write_text(config().model_dump_json())
    model = tmp_path / "model.json"
    model.write_text(policy().model_dump_json())
    result = CliRunner().invoke(
        app,
        [
            "--state-dir",
            str(tmp_path / "state"),
            "pr-scan",
            "https://gitlab.com/octo/app/pull/7",
            str(tmp_path / "out"),
            "--config",
            str(path),
            "--advisory-config",
            str(model),
            "--joern-home",
            str(tmp_path),
            "--replay",
            str(model),
        ],
    )
    assert result.exit_code == 1 and "not configured" in result.stderr
    assert not (tmp_path / "out").exists()
