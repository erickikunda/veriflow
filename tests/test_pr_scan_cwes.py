import json
from dataclasses import replace

import pytest
from typer.testing import CliRunner

from veriflow import joern_profiles, pr_scan_cwes
from veriflow.cli import app
from veriflow.domain import VeriFlowError


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("89", "CWE-89"), ("cwe-89", "CWE-89"), ("CWE-089", "CWE-89"), (" CWE89 ", "CWE-89")],
)
def test_normalize_accepts_common_spellings(raw, expected):
    assert pr_scan_cwes.normalize(raw) == expected


@pytest.mark.parametrize("raw", ["", "CWE-", "CWE-0", "CWE-89x", "SQLi", "CWE-123456", 89, None])
def test_normalize_rejects_with_field_and_no_value(raw):
    with pytest.raises(VeriFlowError, match=r"in cwes\[2\]$") as error:
        pr_scan_cwes.normalize(raw, "cwes", 2)
    assert "SQLi" not in str(error.value)


def test_add_is_default_and_merges_without_duplicates():
    resolved = pr_scan_cwes.resolve(["CWE-89", "22"], ["cwe-89", "CWE-918"])
    assert resolved == {
        "default": ["CWE-22", "CWE-89"],
        "requested": ["CWE-89", "CWE-918"],
        "mode": "add",
        "effective": ["CWE-22", "CWE-89", "CWE-918"],
    }


def test_replace_uses_requested_only_and_needs_one():
    assert pr_scan_cwes.resolve(["CWE-89"], ["CWE-78"], "replace")["effective"] == ["CWE-78"]
    with pytest.raises(VeriFlowError, match="at least one"):
        pr_scan_cwes.resolve(["CWE-89"], [], "replace")
    with pytest.raises(VeriFlowError, match="add or replace"):
        pr_scan_cwes.resolve(["CWE-89"], None, "merge")


def test_malformed_default_names_the_operator_field():
    with pytest.raises(VeriFlowError, match=r"default_cwes\[1\]"):
        pr_scan_cwes.resolve(["CWE-89", "bad"])


def test_list_bounds():
    with pytest.raises(VeriFlowError, match="list"):
        pr_scan_cwes.resolve([], "CWE-89")
    with pytest.raises(VeriFlowError, match="at most"):
        pr_scan_cwes.resolve([], [str(n) for n in range(1, 66)])


def row(result, cwe, language):
    return next(r for r in result["support"] if r["cwe"] == cwe and r["language"] == language)


def test_support_statuses_by_language():
    result = pr_scan_cwes.support(["CWE-78", "CWE-611", "CWE-601"], ["java", "kotlin", "python"])
    assert row(result, "CWE-78", "python")["status"] == "deterministic_and_llm"
    assert row(result, "CWE-611", "python")["status"] == "llm_only"
    assert row(result, "CWE-611", "java")["profiles"][0]["profile"] == (
        "java-spring-xml-entities-v1"
    )
    assert row(result, "CWE-601", "java")["status"] == "llm_only"
    kotlin = row(result, "CWE-78", "kotlin")
    assert kotlin["status"] == "unsupported" and kotlin["reason"] == "no_route_for_language"
    assert result["unsupported_cwes"] == []
    assert result["supported_cwes"] == ["CWE-78", "CWE-611", "CWE-601"]


def test_cwe_unknown_to_catalog_is_reported_and_others_continue():
    result = pr_scan_cwes.support(["CWE-89", "CWE-1336"], ["python"])
    assert result["unsupported_cwes"] == ["CWE-1336"]
    assert result["supported_cwes"] == ["CWE-89"]
    assert row(result, "CWE-1336", "python")["reason"] == "cwe_not_in_catalog"


def test_supported_in_one_changed_language_only_is_supported():
    result = pr_scan_cwes.support(["CWE-1336"], ["kotlin"])
    assert result["unsupported_cwes"] == ["CWE-1336"] and result["supported_cwes"] == []
    result = pr_scan_cwes.support(["CWE-502"], ["java", "kotlin"])
    assert result["unsupported_cwes"] == [] and result["supported_cwes"] == ["CWE-502"]


def test_no_changed_source_is_not_unsupported():
    result = pr_scan_cwes.support(["CWE-89"], [])
    assert result["support"] == [
        {"cwe": "CWE-89", "language": None, "status": "no_changed_source", "profiles": []}
    ]
    assert result["unsupported_cwes"] == [] and result["supported_cwes"] == []


def test_deterministic_routes_equal_the_profile_catalog():
    expected = {
        (cwe, b.language, b.name) for b in joern_profiles.packaged() for cwe in b.cwe_scope or ()
    }
    table = pr_scan_cwes.routes()
    found = {
        (cwe, language, item["profile"])
        for cwe, languages in table.items()
        for language, items in languages.items()
        for item in items
    }
    assert found == expected


def test_only_lookup_feasibility_profiles_lack_a_cwe_scope():
    missing = {
        (b.language, b.name, b.selection) for b in joern_profiles.packaged() if not b.cwe_scope
    }
    assert all(name == "default" and selection == "explicit" for _, name, selection in missing)
    assert {b.rule_id for b in joern_profiles.packaged() if not b.cwe_scope} == {
        f"veriflow/joern-{language}-lookup-{sink}-v1"
        for language, sink in [
            ("python", "system"),
            ("javascript", "eval"),
            ("typescript", "eval"),
            ("go", "command"),
            ("rust", "arg"),
            ("c", "system"),
            ("cpp", "system"),
        ]
    }


def test_every_deterministic_cwe_is_in_the_packaged_catalog():
    assert set(pr_scan_cwes.routes()) <= set(pr_scan_cwes.packaged())


def test_runtime_profile_cwe_becomes_a_route(monkeypatch):
    runtime = replace(
        joern_profiles.packaged()[0],
        name="acme-template-v1",
        cwe_scope=("CWE-1336",),
        source="directory",
    )
    catalog = joern_profiles.Catalog(bindings=(*joern_profiles.packaged(), runtime))
    monkeypatch.setattr(joern_profiles, "catalog", lambda store=None: catalog)
    result = pr_scan_cwes.support(["CWE-1336"], ["java"])
    assert result["support"][0]["status"] == "deterministic_only"
    assert result["support"][0]["profiles"] == [
        {"profile": "acme-template-v1", "source": "directory", "selection": "auto"}
    ]


@pytest.mark.parametrize(
    "document",
    [
        {"schema_version": "2", "cwes": []},
        {"schema_version": "1", "cwes": [{"id": "89", "name": "x", "llm_discovery": True}]},
        {"schema_version": "1", "cwes": [{"id": "CWE-89", "name": "x", "llm_discovery": 1}]},
        {"schema_version": "1", "cwes": [{"id": "CWE-89", "name": "x", "llm_discovery": True}] * 2},
        {"schema_version": "1", "cwes": [{"id": "CWE-89", "name": "", "llm_discovery": True}]},
    ],
)
def test_malformed_packaged_catalog_is_refused(monkeypatch, document):
    class Resource:
        def joinpath(self, _):
            return self

        def read_text(self):
            return json.dumps(document)

    pr_scan_cwes.packaged.cache_clear()
    monkeypatch.setattr(pr_scan_cwes, "files", lambda _: Resource())
    try:
        with pytest.raises(VeriFlowError, match="Malformed packaged"):
            pr_scan_cwes.packaged()
    finally:
        monkeypatch.undo()
        pr_scan_cwes.packaged.cache_clear()


def test_cli_catalog_and_resolution(tmp_path):
    runner = CliRunner()
    state = ["--state-dir", str(tmp_path / "state")]
    listed = runner.invoke(app, [*state, "cwes"])
    assert listed.exit_code == 0, listed.output
    document = json.loads(listed.output)
    assert document["report_kind"] == "pr_scan_cwe_catalog"
    sql = next(item for item in document["cwes"] if item["id"] == "CWE-89")
    assert {
        "language": "java",
        "profile": "default",
        "source": "packaged",
        "selection": "auto",
    } in (sql["deterministic"])
    resolved = runner.invoke(
        app,
        [*state, "cwes", "--default-cwe", "89", "--cwe", "1336", "--language", "python"],
    )
    assert resolved.exit_code == 0, resolved.output
    document = json.loads(resolved.output)
    assert document["cwes"]["effective"] == ["CWE-89", "CWE-1336"]
    assert document["unsupported_cwes"] == ["CWE-1336"]
    failed = runner.invoke(app, [*state, "cwes", "--cwe", "nope", "--cwe-mode", "replace"])
    assert failed.exit_code == 1
    assert json.loads(failed.stderr)["error"] == "Malformed CWE identifier in cwes[0]"
