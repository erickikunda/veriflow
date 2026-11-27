import pytest
from test_pr_scan import change, joern_home, scan  # noqa: F401

from veriflow import joern_batch, joern_profiles
from veriflow.persistence import ScanAttempt

# CWE-89, 22 and 918 plan three Java profiles: default, file-path and url-stream.
THREE = {"cwes": ["CWE-89", "CWE-22", "CWE-918"], "cwe_mode": "replace"}
CHANGED = [change("LookupController.java")]


def attempts(store):
    with store.transaction() as session:
        return {
            (a.report.get("discovery_profile") or "default"): a.report
            for a in session.query(ScanAttempt)
        }


def test_script_loads_the_cpg_once_and_isolates_each_query():
    first = (
        b"@main def exec(cpgFile: String, outFile: String) = {\n"
        b"  importCpg(cpgFile)\n  val a = 1\n}\n"
    )
    text = joern_batch.script([first, first])
    assert text.count("importCpg(cpgFile)") == 3  # one real load and two shadowed calls
    assert text.count("def importCpg(path: String): Unit = ()") == 2
    assert "def q0(cpgFile: String, outFile: String): Any = {" in text
    assert "def q1(cpgFile: String, outFile: String): Any = {" in text
    assert "$outDir/$name.error" in text and text.startswith(
        "@main def exec(cpgFile: String, outDir: String) = {"
    )


@pytest.mark.parametrize(
    ("language", "profile", "expected"),
    [
        ("java", None, True),
        ("java", "java-spring-file-path-v1", True),
        ("python", "python-flask-system-v1", False),  # Flask endpoint hook
        ("csharp", None, False),  # repaired frontend
        ("rust", "rust-env-shell-v1", False),  # Rust toolchain environment
    ],
)
def test_batchable(language, profile, expected):
    assert joern_batch.batchable(joern_profiles.binding(language, profile)) is expected


def test_one_jvm_runs_the_other_profiles(store, tmp_path, joern_home):  # noqa: F811
    result, _ = scan(store, tmp_path, joern_home, CHANGED, **THREE)
    assert [p["discovery_profile"] for p in result["profiles"]] == [
        "default",
        "java-spring-file-path-v1",
        "java-spring-url-stream-v1",
    ]
    assert len(joern_home.analyses) == 1 and len(joern_home.batches) == 1
    assert joern_home.batches[0] == [
        joern_profiles.binding("java", name).rule_id
        for name in ("java-spring-file-path-v1", "java-spring-url-stream-v1")
    ]
    reports = attempts(store)
    assert "batched_analysis" not in reports["default"]
    for name in ("java-spring-file-path-v1", "java-spring-url-stream-v1"):
        batched = reports[name]["batched_analysis"]
        assert (
            batched["cpg_sha256"]
            == reports["default"]["prepared_input"]["shared_cpg"]["cpg_sha256"]
        )
        assert reports[name]["status"] == "partial"
    assert [s["name"] for s in result["stages"]].count("batch java") == 1
    assert set(result["timing"]) == {
        "acquire",
        "import",
        "scan",
        "llm_discovery",
        "triage",
        "export",
    }


def test_batched_and_separate_runs_give_the_same_candidates(
    store,
    tmp_path,
    joern_home,  # noqa: F811
):
    batched, _ = scan(store, tmp_path, joern_home, CHANGED, name="one", **THREE)
    separate, _ = scan(
        store, tmp_path, joern_home, CHANGED, name="two", batch_profiles=False, **THREE
    )
    assert len(joern_home.batches) == 1 and len(joern_home.analyses) == 1 + 3

    def shape(result):
        return sorted(
            (c["discovery_profile"], c["rule_id"], c["path"], c["line"], c["relevance"])
            for c in result["candidates"]
        )

    assert shape(batched) == shape(separate)


def test_a_failed_batch_falls_back_to_separate_runs(store, tmp_path, joern_home):  # noqa: F811
    joern_home.batch_hooks["fail"] = True
    result, _ = scan(store, tmp_path, joern_home, CHANGED, **THREE)
    assert len(joern_home.analyses) == 3
    assert all(p["status"] == "scanned" for p in result["profiles"])
    assert not any("batched_analysis" in r for r in attempts(store).values())


def test_a_query_without_output_runs_on_its_own(store, tmp_path, joern_home):  # noqa: F811
    joern_home.batch_hooks["skip"] = {1}
    scan(store, tmp_path, joern_home, CHANGED, **THREE)
    reports = attempts(store)
    assert "batched_analysis" in reports["java-spring-file-path-v1"]
    assert "batched_analysis" not in reports["java-spring-url-stream-v1"]
    assert len(joern_home.analyses) == 2


def test_a_mismatched_precomputed_output_is_rejected(store, tmp_path, joern_home, monkeypatch):  # noqa: F811
    real = joern_batch.run_batch

    def tampered(*args, **kwargs):
        outputs, info = real(*args, **kwargs)
        for value in outputs.values():
            value["query_sha256"] = "0" * 64
        return outputs, info

    monkeypatch.setattr(joern_batch, "run_batch", tampered)
    scan(store, tmp_path, joern_home, CHANGED, **THREE)
    reports = attempts(store)
    for name in ("java-spring-file-path-v1", "java-spring-url-stream-v1"):
        assert reports[name]["batched_analysis_rejected"] is True
        assert "batched_analysis" not in reports[name]
    assert len(joern_home.analyses) == 3


def test_two_profiles_do_not_batch_one(store, tmp_path, joern_home):  # noqa: F811
    scan(
        store,
        tmp_path,
        joern_home,
        CHANGED,
        cwes=["CWE-89", "CWE-22"],
        cwe_mode="replace",
    )
    assert joern_home.batches == [] and len(joern_home.analyses) == 2


def test_batch_refuses_a_changed_cpg(store, tmp_path, joern_home):  # noqa: F811
    scan(store, tmp_path, joern_home, CHANGED, **THREE)
    prepared = attempts(store)["default"]["prepared_input"]
    bindings = [joern_profiles.binding("java", "java-spring-file-path-v1")] * 2
    with pytest.raises(Exception, match="Shared CPG changed"):
        joern_batch.run_batch(
            store, joern_home.path, prepared["path"], "f" * 64, bindings, 60, 2048
        )
