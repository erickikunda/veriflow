import json

import pytest
from test_pr_scan import JAVA, change, joern_home, scan  # noqa: F401
from test_triage import FakeAdapter, policy

from veriflow import pr_scan_cwes
from veriflow.llm_discovery import (
    PR_PROMPT_VERSION,
    DiffDiscoveryPacket,
    DiscoveryOptions,
    build_diff_packet,
    discovery_body,
    run_diff_discovery,
)
from veriflow.persistence import DiscoveryCall, ScanAttempt


@pytest.fixture
def response(tmp_path):
    """Write one replay discovery response citing E1 and return its path."""
    folder = tmp_path / "replies"
    folder.mkdir()

    def write(path, proposals):
        body = {
            "schema_version": "1",
            "proposals": [
                {
                    "cwe": cwe,
                    "weakness": f"{cwe} candidate",
                    "primary": {"evidence_id": "E1", "path": path, "line": line, "end_line": line},
                    "related": [],
                    "attacker_control_hypothesis": "Request data may reach this line",
                    "impact_hypothesis": "Unknown impact",
                    "unknowns": ["route exposure"],
                    "confidence": "low",
                }
                for cwe, line in proposals
            ],
            "coverage_notes": [],
        }
        target = folder / f"reply-{len(list(folder.iterdir()))}.json"
        target.write_text(json.dumps(body))
        return target

    return write


def discovery(path, key="pr-scan"):
    return DiscoveryOptions(policy(), path, key)


def attempt_for(store, result):
    with store.transaction() as session:
        return session.get(ScanAttempt, result["profiles"][0]["attempt_id"])


# The packet


def test_packet_is_built_from_marked_hunks(store, tmp_path, joern_home):  # noqa: F811
    result, _ = scan(
        store, tmp_path, joern_home, [change("LookupRepository.java", "@@ -6 +6 @@\n-a\n+b")]
    )
    attempt = attempt_for(store, result)
    changes = [
        {
            "path": "LookupRepository.java",
            "status": "modified",
            "patch_state": "parsed",
            "ranges": {"added": [[6, 6]], "deleted_before": [], "hunks": [[6, 6]]},
        },
        {
            "path": "LookupService.java",
            "status": "modified",
            "patch_state": "parsed",
            "ranges": {"added": [[2, 2]], "deleted_before": [], "hunks": [[2, 2]]},
        },
    ]
    packet, selection = build_diff_packet(
        store, attempt.id, changes, ["CWE-89"], {"CWE-89": ("executequery",)}, context=1
    )
    assert isinstance(packet, DiffDiscoveryPacket) and packet.target_cwes == ["CWE-89"]
    assert [(e.path, e.line, e.end_line) for e in packet.excerpts] == [
        ("LookupRepository.java", 5, 7)
    ]
    assert "executeQuery" in packet.excerpts[0].text
    assert (packet.eligible_files, packet.examined_files, packet.deferred_files) == (2, 1, 1)
    assert selection["marked_hunks"] == 1 and selection["deferred_hunks"] == 0
    body = discovery_body(packet, policy())
    assert "target_cwes" in body["input"] and "never return CWE-Other" in body["instructions"]


def test_no_marker_means_no_model_call(store, tmp_path, joern_home):  # noqa: F811
    result, _ = scan(store, tmp_path, joern_home, [change("LookupController.java")])
    attempt = attempt_for(store, result)
    changes = [
        {
            "path": "LookupController.java",
            "status": "modified",
            "patch_state": "parsed",
            "ranges": {"added": [[3, 3]], "deleted_before": [], "hunks": [[3, 3]]},
        }
    ]
    outcome = run_diff_discovery(
        store, attempt.id, discovery(None), changes, ["CWE-918"], {"CWE-918": ("urlopen",)}
    )
    assert outcome["state"] == "skipped_no_marker" and outcome["live_model_calls"] == 0
    with store.transaction() as session:
        assert session.query(DiscoveryCall).count() == 0


def test_skip_off_sends_the_hunks_anyway(store, tmp_path, joern_home, response):  # noqa: F811
    result, _ = scan(store, tmp_path, joern_home, [change("LookupController.java")])
    attempt = attempt_for(store, result)
    changes = [
        {
            "path": "LookupController.java",
            "status": "modified",
            "patch_state": "parsed",
            "ranges": {"added": [[5, 5]], "deleted_before": [], "hunks": [[5, 5]]},
        }
    ]
    reply = response("LookupController.java", [])
    outcome = run_diff_discovery(
        store,
        attempt.id,
        discovery(reply),
        changes,
        ["CWE-918"],
        {"CWE-918": ("urlopen",)},
        skip=False,
    )
    assert outcome["state"] == "completed" and outcome["prompt_version"] == PR_PROMPT_VERSION


def test_large_diffs_are_bounded_and_counted(store, tmp_path, joern_home):  # noqa: F811
    big = "".join(f"  query{n}();\n" + "\n" * 30 for n in range(40)).encode()
    source = {**JAVA, "Big.java": b"class Big {\n" + big + b"}\n"}
    result, _ = scan(store, tmp_path, joern_home, [change("LookupController.java")], source=source)
    attempt = attempt_for(store, result)
    hunks = [[2 + n * 31, 2 + n * 31] for n in range(40)]
    changes = [
        {
            "path": "Big.java",
            "status": "modified",
            "patch_state": "parsed",
            "ranges": {"added": hunks, "deleted_before": [], "hunks": hunks},
        }
    ]
    packet, selection = build_diff_packet(
        store, attempt.id, changes, ["CWE-89"], {"CWE-89": ("query",)}, max_excerpts=8, context=2
    )
    assert len(packet.excerpts) == 8 and packet.deferred_hunks == 32
    assert all(e.end_line - e.line + 1 <= 80 for e in packet.excerpts)


def test_unparsed_patch_sends_the_file_in_bounded_chunks(store, tmp_path, joern_home):  # noqa: F811
    long_file = b"class Long {\n" + b"  void sql() { query(); }\n" * 200 + b"}\n"
    source = {**JAVA, "Long.java": long_file}
    result, _ = scan(store, tmp_path, joern_home, [change("LookupController.java")], source=source)
    attempt = attempt_for(store, result)
    changes = [
        {"path": "Long.java", "status": "modified", "patch_state": "unavailable", "ranges": None}
    ]
    packet, _ = build_diff_packet(
        store, attempt.id, changes, ["CWE-89"], {"CWE-89": ("query",)}, max_excerpts=12
    )
    assert packet.excerpts[0].line == 1 and packet.excerpts[0].end_line == 80
    assert packet.deferred_hunks == 0 and len(packet.excerpts) == 3


def test_catalog_markers_exist_for_every_llm_cwe():
    for cwe, entry in pr_scan_cwes.packaged().items():
        if entry.llm_discovery:
            assert entry.markers, cwe
    assert pr_scan_cwes.markers(["CWE-1336"]) == {"CWE-1336": ()}


# Through the orchestrator


def test_off_target_and_other_proposals_are_dropped(store, tmp_path, joern_home, response):  # noqa: F811
    reply = response("LookupRepository.java", [("CWE-89", 6), ("CWE-79", 6), ("CWE-Other", 6)])
    result, _ = scan(
        store,
        tmp_path,
        joern_home,
        [change("LookupRepository.java", "@@ -6 +6 @@\n-a\n+b")],
        opts={"discovery": discovery(reply)},
    )
    [first] = result["llm"]["discovery"]
    assert first["target_cwes"] == ["CWE-89"] and first["off_target_proposals"] == 2
    assert first["candidate_rows_created"] == 1
    # The one CWE-89 proposal sits on the Joern sink, so it merges into the Joern candidate.
    llm = [c for c in result["candidates"] if c["origin"] == "llm_discovery"]
    assert len(llm) == 1 and llm[0]["triage"]["state"] == "duplicate"


def test_llm_only_language_gets_a_discovery_only_attempt(store, tmp_path, joern_home, response):  # noqa: F811
    view = b"class View {\n  void show(Response response, String name) {\n" + (
        b"    response.getWriter().write(name);\n  }\n}\n"
    )
    reply = response("View.java", [("CWE-79", 3)])
    adapter = FakeAdapter()
    result, _ = scan(
        store,
        tmp_path,
        joern_home,
        [change("View.java", "@@ -3 +3 @@\n-a\n+b")],
        adapter,
        source={**JAVA, "View.java": view},
        cwes=["CWE-79"],
        cwe_mode="replace",
        opts={"discovery": discovery(reply)},
    )
    assert joern_home.builds == []
    assert result["state"] != "failed", (result.get("failure"), result["llm"], result["stages"])
    assert [(p["language"], p["discovery_profile"], p["status"]) for p in result["profiles"]] == [
        ("java", "llm-only", "scanned")
    ]
    assert result["candidates"], result["llm"]["discovery"]
    [candidate] = result["candidates"]
    assert candidate["origin"] == "llm_discovery" and candidate["cwe"] == "CWE-79"
    assert candidate["relevance"] == "in_diff" and candidate["triage"]["source"] == "model"
    assert adapter.calls == 1
    assert result["reports"] and result["reports"][0]["discovery_profile"] == "llm-only"
    assert not [g for g in result["coverage_gaps"] if g["kind"].startswith("llm_discovery")]


def test_skipped_discovery_is_a_coverage_gap(store, tmp_path, joern_home):  # noqa: F811
    result, _ = scan(
        store,
        tmp_path,
        joern_home,
        [change("LookupController.java", "@@ -3 +3 @@\n-a\n+b")],
        cwes=["CWE-611"],
        cwe_mode="replace",
        opts={"discovery": discovery(None)},
    )
    gaps = [g for g in result["coverage_gaps"] if g["kind"] == "llm_discovery_not_completed"]
    assert gaps == [
        {"kind": "llm_discovery_not_completed", "language": "java", "state": "skipped_no_marker"}
    ]
    assert result["llm"]["discovery_calls"] == 0 and result["state"] == "completed_with_gaps"
