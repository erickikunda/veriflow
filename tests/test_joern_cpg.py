import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_slice03 import captured_source as captured_source

from veriflow import joern, joern_cpg, joern_profiles
from veriflow.domain import VeriFlowError
from veriflow.joern_claims import prepared_source

SECOND = "java-spring-file-path-v1"


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """Fake Joern: prepare writes the CPG it is told to; analyze emits one flow per profile."""
    home = tmp_path / "joern"
    (home / "lib").mkdir(parents=True)
    (home / "lib" / f"io.joern.joern-cli-{joern.VERSION}.jar").touch()
    calls = SimpleNamespace(prepare=[], analyze=[], fail_prepare=False, during_analyze=None)

    def fake(command, root, name, timeout):
        if name == "prepare":
            calls.prepare.append((command, root))
            if calls.fail_prepare:
                raise VeriFlowError("Joern prepare failed; inspect stage log")
            Path(command[command.index("--output") + 1]).write_bytes(b"synthetic cpg")
            (root / "prepare.log").write_text("built\n")
            return
        calls.analyze.append(command)
        if calls.during_analyze:
            calls.during_analyze()
        rule = calls.rule
        doc = {
            "schema_version": "2",
            "represented_java_files": ["App.java"],
            "source_count": 1,
            "sink_count": 1,
            "engine_id": "joern",
            "rule_id": rule,
            "flow_count": 1,
            "paths": [[{"file": "App.java", "line": 1}]],
        }
        (root / "flows.json").write_text(json.dumps(doc))

    monkeypatch.setattr(joern, "stage", fake)
    return SimpleNamespace(home=home, calls=calls)


def scan(store, run, tools, profile=None, **kwargs):
    tools.calls.rule = joern_profiles.binding("java", profile, store).rule_id
    return joern.discover(store, run, tools.home, discovery_profile=profile, **kwargs)


def java_run(captured_source):
    return captured_source({"App.java": "class App {}\n", "README.md": "x\n"})


def test_profiles_of_one_snapshot_share_one_cpg(store, captured_source, tools):
    run = java_run(captured_source)
    first = scan(store, run, tools, share_cpg=True)
    second = scan(store, run, tools, SECOND, share_cpg=True)
    assert first["status"] == second["status"] == "partial"
    assert len(tools.calls.prepare) == 1 and len(tools.calls.analyze) == 2
    one, two = first["prepared_input"], second["prepared_input"]
    assert one["shared_cpg"]["key"] == two["shared_cpg"]["key"]
    assert one["shared_cpg"]["reused"] is False and two["shared_cpg"]["reused"] is True
    assert two["shared_cpg"]["built_by_attempt"] == first["attempt_id"]
    assert one["shared_cpg"]["cpg_sha256"] == two["shared_cpg"]["cpg_sha256"]
    assert one["path"] == two["path"] and "source_root" not in one
    # Both analyses read the shared CPG; no attempt keeps its own copy of source or CPG.
    assert all(f"cpgFile={one['path']}" in command for command in tools.calls.analyze)
    for report in (first, second):
        attempt = store.root / "scans" / report["attempt_id"]
        assert not (attempt / "cpg.bin").exists() and not (attempt / "source").exists()
        assert (attempt / "prepare.log").read_text() == "built\n"
        assert report["joern_diagnostics"]["stages"]["prepare"]["state"] == "observed"
        assert report["stage_seconds"]["prepare"] >= 0


def test_without_sharing_each_profile_builds_in_its_attempt(store, captured_source, tools):
    run = java_run(captured_source)
    first = scan(store, run, tools)
    scan(store, run, tools, SECOND)
    assert len(tools.calls.prepare) == 2
    assert "shared_cpg" not in first["prepared_input"]
    attempt = store.root / "scans" / first["attempt_id"]
    assert first["prepared_input"]["path"] == str(attempt / "cpg.bin")
    assert (attempt / "source" / "App.java").is_file()


def rejected_and_built_privately(store, report, tools, builds):
    """A shared copy that failed its check: not used, not changed, and built in the attempt."""
    attempt = store.root / "scans" / report["attempt_id"]
    assert report["status"] == "partial" and "shared_cpg" not in report["prepared_input"]
    assert report["prepared_input"]["path"] == str(attempt / "cpg.bin")
    assert (attempt / "source" / "App.java").is_file() and len(tools.calls.prepare) == builds
    return report["prepared_input"]["shared_cpg_rejected"]


def test_changed_cpg_is_never_reused(store, captured_source, tools):
    run = java_run(captured_source)
    first = scan(store, run, tools, share_cpg=True)
    Path(first["prepared_input"]["path"]).write_bytes(b"tampered")
    second = scan(store, run, tools, SECOND, share_cpg=True)
    rejected = rejected_and_built_privately(store, second, tools, builds=2)
    assert rejected == {
        "key": first["prepared_input"]["shared_cpg"]["key"],
        "reason": "Shared CPG integrity changed",
    }
    assert Path(first["prepared_input"]["path"]).read_bytes() == b"tampered"


def test_changed_shared_source_is_never_reused(store, captured_source, tools):
    run = java_run(captured_source)
    first = scan(store, run, tools, share_cpg=True)
    shared = joern_cpg.location(store, first["prepared_input"]["shared_cpg"]["key"])
    (shared.source / "App.java").write_text("class Other {}\n")
    second = scan(store, run, tools, SECOND, share_cpg=True)
    rejected = rejected_and_built_privately(store, second, tools, builds=2)
    assert rejected["reason"] == "Prepared source changed"
    # The private copy comes from the verified snapshot, not from the changed shared file.
    attempt = store.root / "scans" / second["attempt_id"]
    assert (attempt / "source" / "App.java").read_text() == "class App {}\n"


def test_cpg_changed_during_analysis_fails_the_attempt(store, captured_source, tools):
    run = java_run(captured_source)
    first = scan(store, run, tools, share_cpg=True)
    cpg = Path(first["prepared_input"]["path"])
    tools.calls.during_analyze = lambda: cpg.write_bytes(b"changed while analysing")
    second = scan(store, run, tools, SECOND, share_cpg=True)
    assert second["status"] == "failed" and second["failed_stage"] == "normalize_and_verify"


def test_failed_build_is_not_published_and_is_built_again(store, captured_source, tools):
    run = java_run(captured_source)
    tools.calls.fail_prepare = True
    failed = scan(store, run, tools, share_cpg=True)
    assert failed["status"] == "failed" and failed["failed_stage"] == "prepare"
    shared = joern_cpg.location(store, failed["prepared_input"]["shared_cpg"]["key"])
    assert not shared.metadata.exists()
    tools.calls.fail_prepare = False
    rebuilt = scan(store, run, tools, SECOND, share_cpg=True)
    assert rebuilt["status"] == "partial"
    assert rebuilt["prepared_input"]["shared_cpg"]["reused"] is False
    assert len(tools.calls.prepare) == 2 and shared.metadata.is_file()


def test_unpublished_directory_left_by_a_crash_is_cleared(store, captured_source, tools):
    run = java_run(captured_source)
    tools.calls.fail_prepare = True
    crashed = scan(store, run, tools, share_cpg=True)
    shared = joern_cpg.location(store, crashed["prepared_input"]["shared_cpg"]["key"])
    (shared.source / "left-over.txt").write_text("partial build\n")
    tools.calls.fail_prepare = False
    second = scan(store, run, tools, SECOND, share_cpg=True)
    assert second["status"] == "partial"
    assert second["prepared_input"]["shared_cpg"]["reused"] is False
    assert not (shared.source / "left-over.txt").exists()


def test_referenced_copy_without_metadata_is_kept_and_not_used(store, captured_source, tools):
    run = java_run(captured_source)
    first = scan(store, run, tools, share_cpg=True)
    shared = joern_cpg.location(store, first["prepared_input"]["shared_cpg"]["key"])
    shared.metadata.unlink()
    second = scan(store, run, tools, SECOND, share_cpg=True)
    rejected = rejected_and_built_privately(store, second, tools, builds=2)
    assert "attempts refer to it" in rejected["reason"]
    # The first attempt's evidence gate still has its source.
    assert (shared.source / "App.java").is_file() and shared.cpg.is_file()


def test_failed_shared_build_keeps_its_log_in_the_attempt(store, captured_source, tools):
    run = java_run(captured_source)
    tools.calls.fail_prepare = True
    original = joern.stage

    def failing_with_log(command, root, name, timeout):
        if name == "prepare":
            (root / "prepare.log").write_text("frontend failed\n")
        return original(command, root, name, timeout)

    joern.stage = failing_with_log
    try:
        failed = scan(store, run, tools, share_cpg=True)
    finally:
        joern.stage = original
    attempt = store.root / "scans" / failed["attempt_id"]
    assert failed["failed_stage"] == "prepare"
    assert (attempt / "prepare.log").read_text() == "frontend failed\n"
    assert failed["joern_diagnostics"]["stages"]["prepare"]["state"] == "observed"


def test_changed_frontend_or_jdk_builds_again(store, captured_source, tools, monkeypatch):
    run = java_run(captured_source)
    first = scan(store, run, tools, share_cpg=True)
    frontend = tools.home / "frontends" / "javasrc2cpg" / "lib"
    frontend.mkdir(parents=True)
    (frontend / "javasrc2cpg.jar").write_bytes(b"patched frontend")
    second = scan(store, run, tools, SECOND, share_cpg=True)
    keys = [r["prepared_input"]["shared_cpg"]["key"] for r in (first, second)]
    assert keys[0] != keys[1] and len(tools.calls.prepare) == 2
    jdk = tools.home.parent / "jdk"
    (jdk / "bin").mkdir(parents=True)
    (jdk / "bin" / "java").write_text("#!/bin/sh\n")
    (jdk / "release").write_text('JAVA_VERSION="21.0.9"\n')
    monkeypatch.setenv("JAVA_HOME", str(jdk))
    with_jdk = joern_cpg.tool_fingerprint(tools.home)
    (jdk / "release").write_text('JAVA_VERSION="17.0.2"\n')
    assert joern_cpg.tool_fingerprint(tools.home) != with_jdk


def test_changed_tool_installation_builds_again(store, captured_source, tools):
    run = java_run(captured_source)
    first = scan(store, run, tools, share_cpg=True)
    (tools.home / "lib" / "io.joern.javasrc2cpg-patched.jar").write_bytes(b"patched")
    second = scan(store, run, tools, SECOND, share_cpg=True)
    assert (
        first["prepared_input"]["shared_cpg"]["key"]
        != (second["prepared_input"]["shared_cpg"]["key"])
    )
    assert second["prepared_input"]["shared_cpg"]["reused"] is False
    assert len(tools.calls.prepare) == 2


def test_key_changes_with_what_the_frontend_reads_only():
    files = [SimpleNamespace(path="A.java", sha256="a" * 64)]
    base = ("4.0", "java", "javasrc2cpg", None, "s" * 64, files, None)
    key = joern_cpg.cpg_key(*base)
    assert key == joern_cpg.cpg_key(*base[:5], list(reversed(files)), None)
    changes = [
        ("4.1", *base[1:]),
        (base[0], "python", *base[2:]),
        (*base[:3], {"receipt_sha256": "r"}, *base[4:]),
        (*base[:4], "t" * 64, *base[5:]),
        (*base[:5], [SimpleNamespace(path="A.java", sha256="b" * 64)], None),
        (*base[:6], b"[package]\n"),
    ]
    assert all(joern_cpg.cpg_key(*change) != key for change in changes)


def test_gate_finds_the_shared_copy_from_its_key(tmp_path):
    root = tmp_path / "scans" / "attempt"
    assert prepared_source(root, {"prepared_input": {"kind": "joern_cpg"}}) == root / "source"
    key = "a" * 64
    # The recorded absolute path is ignored, so a moved state directory still resolves.
    moved = {
        "prepared_input": {"source_root": "/state/scans/cpg/x/source", "shared_cpg": {"key": key}}
    }
    assert prepared_source(root, moved) == tmp_path / "scans" / "cpg" / key / "source"
    for wrong in ("../" + "a" * 61, "k", None, "A" * 64):
        doc = {"prepared_input": {"shared_cpg": {"key": wrong}}}
        with pytest.raises(VeriFlowError, match="unexpected_source_root"):
            prepared_source(root, doc)


def test_gate_refuses_a_linked_shared_copy(tmp_path):
    root = tmp_path / "scans" / "attempt"
    key = "b" * 64
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "source").mkdir(parents=True)
    (tmp_path / "scans" / "cpg").mkdir(parents=True)
    (tmp_path / "scans" / "cpg" / key).symlink_to(elsewhere)
    with pytest.raises(VeriFlowError, match="unexpected_source_root"):
        prepared_source(root, {"prepared_input": {"shared_cpg": {"key": key}}})


@pytest.mark.parametrize("heap_mb,flag", [(2048, "2g"), (4096, "4g"), (1536, "1536m")])
def test_heap_reaches_both_jvms_and_the_report(store, captured_source, tools, heap_mb, flag):
    run = java_run(captured_source)
    report = scan(store, run, tools, share_cpg=True, heap_mb=heap_mb)
    assert f"-J-Xmx{flag}" in tools.calls.prepare[0][0]
    assert f"-J-Xmx{flag}" in tools.calls.analyze[0]
    assert report["requested_heap_mb_per_jvm"] == heap_mb


@pytest.mark.parametrize("heap_mb", [1023, 262145, "4096", 2048.0])
def test_heap_outside_the_range_is_refused(store, captured_source, tools, heap_mb):
    run = java_run(captured_source)
    with pytest.raises(VeriFlowError, match="heap"):
        scan(store, run, tools, heap_mb=heap_mb)


def test_csharp_frontend_heap_is_replaced(store, captured_source, tools, monkeypatch, tmp_path):
    from veriflow import joern_csharp

    command = ["java", "-Xmx2g", "-cp", "classes", "io.joern.csharpsrc2cpg.Main"]
    monkeypatch.setattr(
        joern_csharp, "repaired_frontend", lambda store, home, repair: (command, {"r": 1})
    )
    run = captured_source({"App.cs": "class App {}\n"})
    tools.calls.rule = joern_profiles.binding("csharp", None, store).rule_id
    joern.discover(store, run, tools.home, language="csharp", repair_dir=tmp_path, heap_mb=6144)
    built = tools.calls.prepare[0][0]
    assert "-Xmx6g" in built and "-Xmx2g" not in built


def test_auto_profile_selection_keeps_sharing_and_heap(monkeypatch):
    from veriflow import joern_pipeline, joern_selection

    received = {}

    def fake(*args, **kwargs):
        received.update(kwargs)
        return {"status": "incomplete"}

    monkeypatch.setattr(joern_selection, "scan_selected", fake)
    joern_pipeline.scan_run(
        None, "run", "auto", "home", None, None, 60, 60, False, "auto", share_cpg=True, heap_mb=4096
    )
    assert received["share_cpg"] is True and received["heap_mb"] == 4096


def test_copy_being_built_elsewhere_makes_a_private_build(store, captured_source, tools):
    run = java_run(captured_source)
    first = scan(store, run, tools, share_cpg=True)
    shared = joern_cpg.location(store, first["prepared_input"]["shared_cpg"]["key"])
    with joern_cpg.building(store, shared):
        second = scan(store, run, tools, SECOND, share_cpg=True)
    rejected = second["prepared_input"]["shared_cpg_rejected"]
    assert rejected["reason"] == "Shared CPG is being built by another worker"
    assert second["status"] == "partial" and len(tools.calls.prepare) == 2
    third = scan(store, run, tools, SECOND, share_cpg=True)
    assert third["prepared_input"]["shared_cpg"]["reused"] is True


def test_paused_scan_lets_the_worker_lock_go_during_joern_stages(store, captured_source, tools):
    from veriflow.persistence import exclusive_worker

    run = java_run(captured_source)
    free = []
    original = joern.stage

    def probing(command, root, name, timeout):
        try:
            with exclusive_worker(store.root):
                free.append(name)
        except VeriFlowError:
            pass
        return original(command, root, name, timeout)

    joern.stage = probing
    try:
        scan(store, run, tools, share_cpg=True, pause_worker=True)
        scan(store, run, tools, SECOND, share_cpg=True)
    finally:
        joern.stage = original
    # Paused: free during prepare and analyze; not paused: held throughout.
    assert free == ["prepare", "analyze"]


def test_scan_that_cannot_take_the_lock_back_writes_nothing(store, captured_source, tools):
    import threading

    from sqlalchemy import select

    from veriflow import persistence
    from veriflow.persistence import ScanAttempt, exclusive_worker

    run = java_run(captured_source)
    entered, release = threading.Event(), threading.Event()

    def hold():
        with exclusive_worker(store.root, wait_seconds=5):
            entered.set()
            release.wait(10)

    holder = threading.Thread(target=hold)
    tools.calls.during_analyze = lambda: (holder.start(), entered.wait(5))
    original = persistence.WorkerLock.paused
    # A short take-back wait stands in for the hour a real one waits.
    persistence.WorkerLock.paused = lambda self: original(self, wait_back=0.2)
    try:
        with pytest.raises(VeriFlowError, match="already owns"):
            scan(store, run, tools, share_cpg=True, pause_worker=True)
    finally:
        persistence.WorkerLock.paused = original
        release.set()
        holder.join(5)
    with store.transaction() as session:
        reports = [attempt.report for attempt in session.scalars(select(ScanAttempt))]
    # As after a crash: still running, with no failure written without the lock.
    assert [report["status"] for report in reports] == ["running"]
