"""Measured single-host runs of the CSV pipeline per benchmark repository; time is not coverage."""

import contextlib
import csv
import hashlib
import json
import math
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from veriflow.domain import VeriFlowError
from veriflow.pipeline_timing import from_log

MAX_MANIFEST_BYTES = 1024 * 1024
MAX_REPOSITORIES = 1000
REPO_ID = r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
PROFILE = r"[a-z0-9_+-]{1,32}/[A-Za-z0-9._-]{1,64}"
# Corpus size the plan asks for before an estimate can stand for real repositories.
REPRESENTATIVE_SAMPLE = 50
# After an interrupt, how long the pipeline gets to stop Joern and record its failure.
STOP_GRACE = 60
# After SIGKILL, how long to wait for the process to be reaped before giving up.
KILL_WAIT = 30
RETRY_STATUSES = {"retrying", "rate_limited_retry"}
USABLE_STATUSES = {"completed", "partial"}
REPLAY_RESPONSE = {
    "status": "completed",
    "decision": {
        "verdict": "abstain",
        "rationale": "Measurement run; no model was consulted and no assessment was performed.",
        "evidence_ids": [],
        "counterevidence": "A real evidence-based review is still required.",
        "claims": [],
    },
    "usage": {"input_tokens": 0, "output_tokens": 0},
}
INTERPRETATION = (
    "Elapsed time and resource use of local runs only. It says nothing about coverage quality "
    "or security results, and it is not measured fleet throughput."
)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ArchiveSource(Strict):
    """A local TAR/ZIP under the input root, pinned by its SHA-256."""

    kind: Literal["archive"]
    source_uri: str = Field(min_length=1, max_length=1024)
    archive_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("source_uri")
    @classmethod
    def relative(cls, value):
        path = Path(value)
        if path.is_absolute() or ".." in path.parts or "\\" in value:
            raise ValueError("source_uri must be a relative path under the input root")
        return value


class GitSource(Strict):
    """A Git repository pinned by a full commit; F00 records it but does not acquire it."""

    kind: Literal["git"]
    url: str = Field(pattern=r"^https://[^\s@]+$", max_length=2048)
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")


class BenchmarkRepository(Strict):
    repo_id: str = Field(pattern=f"^{REPO_ID}$")
    source: Annotated[ArchiveSource | GitSource, Field(discriminator="kind")]
    languages: list[Annotated[str, Field(pattern=r"^[a-z0-9_+-]{1,32}$")]] = Field(max_length=32)
    size_class: Literal["small", "medium", "large", "xlarge"]
    expected_profiles: list[Annotated[str, Field(pattern=f"^{PROFILE}$")]] | None = Field(
        default=None, max_length=256
    )
    model_policy: Literal["off", "advisory", "discovery", "both"]
    classification: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    owner: str = Field(pattern=r"^[A-Za-z0-9._@-]{1,128}$")


class BenchmarkManifest(Strict):
    schema_version: Literal["1"]
    manifest_kind: Literal["fleet_benchmark"]
    corpus: Literal["fixture", "representative"]
    repositories: list[BenchmarkRepository] = Field(min_length=1, max_length=MAX_REPOSITORIES)

    @model_validator(mode="after")
    def unique(self):
        seen = set()
        for repository in self.repositories:
            if repository.repo_id.lower() in seen:
                raise ValueError(f"duplicate repo_id {repository.repo_id}")
            seen.add(repository.repo_id.lower())
        return self


def read_manifest(path):
    """The validated manifest and the SHA-256 of its exact bytes."""
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise VeriFlowError("Benchmark manifest exceeds 1 MiB")
    try:
        manifest = BenchmarkManifest.model_validate_json(raw)
    except ValidationError as exc:
        # Field locations and types only; the input values are not repeated.
        problems = "; ".join(
            f"{'.'.join(str(part) for part in error['loc']) or 'manifest'}: {error['type']}"
            for error in exc.errors()[:10]
        )
        raise VeriFlowError(f"Benchmark manifest is invalid: {problems}") from None
    return manifest, hashlib.sha256(raw).hexdigest()


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def tree_bytes(root):
    """Bytes of the regular files under root; symlinks and files that vanish are not counted."""
    total, pending = 0, [root]
    while pending:
        try:
            entries = list(os.scandir(pending.pop()))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    pending.append(entry.path)
                elif entry.is_file(follow_symlinks=False):
                    total += entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
    return total


def maxrss_bytes(value):
    # Linux reports KiB; macOS reports bytes.
    return value if sys.platform == "darwin" else value * 1024


class Sampler:
    """Peak bytes under one directory, sampled on a thread; it misses peaks between samples."""

    def __init__(self, root, interval):
        self.root, self.interval, self.peak, self.samples = root, interval, 0, 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, name="disk-sampler", daemon=True)

    def run(self):
        while True:
            self.peak = max(self.peak, tree_bytes(self.root))
            self.samples += 1
            if self.stop.wait(self.interval):
                return

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()
        self.peak = max(self.peak, tree_bytes(self.root))
        self.samples += 1


def stop(pid, reaped):
    """Interrupt the process group, kill it after the grace period, and wait a bounded time.

    SIGINT lets the pipeline kill its Joern session and record the failed stage. A second
    interrupt during the grace period still reaches the SIGKILL.
    """
    try:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pid, signal.SIGINT)
        reaped.wait(STOP_GRACE)
    finally:
        if not reaped.is_set():
            with contextlib.suppress(ProcessLookupError):
                os.killpg(pid, signal.SIGKILL)
            reaped.wait(KILL_WAIT)


def execute(argv, directory, watch, timeout, interval, env=None):
    """Run argv in its own session; the rusage covers it and every descendant it waited for."""
    result = {}
    # An Event, not Thread.join: an interrupted join can leave is_alive() wrongly False.
    reaped = threading.Event()
    with (
        (directory / "stdout.log").open("wb") as stdout,
        (directory / "stderr.log").open("wb") as stderr,
        Sampler(watch, interval) as sampler,
    ):
        started = time.monotonic()
        process = subprocess.Popen(
            argv,
            cwd=directory,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )

        def reap():
            _, status, usage = os.wait4(process.pid, 0)
            result.update(status=status, usage=usage, seconds=time.monotonic() - started)
            reaped.set()

        reaper = threading.Thread(target=reap, name="reaper", daemon=True)
        try:
            reaper.start()
            reaped.wait(timeout)
        except BaseException:
            # An operator interrupt: the child has its own session and never receives it.
            stop(process.pid, reaped)
            raise
        timed_out = not reaped.is_set()
        if timed_out:
            stop(process.pid, reaped)
        if not reaped.is_set():
            raise VeriFlowError("Measured process did not exit after SIGKILL")
        # Popen must not wait for a pid that wait4 has already reaped.
        process.returncode = os.waitstatus_to_exitcode(result["status"])
    usage = result["usage"]
    return {
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "wall_seconds": round(result["seconds"], 3),
        "cpu_user_seconds": round(usage.ru_utime, 3),
        "cpu_system_seconds": round(usage.ru_stime, 3),
        "peak_rss_bytes": maxrss_bytes(usage.ru_maxrss),
        "peak_state_bytes": sampler.peak,
        "disk_samples": sampler.samples,
    }


def veriflow_command():
    found = Path(sys.executable).parent / "veriflow"
    if not found.is_file():
        raise VeriFlowError("The veriflow entry point is not installed next to this Python")
    return [str(found)]


def pipeline_argv(state, intake, input_root, output, joern_home, config, replay):
    """The local CSV pipeline with its current defaults and a replay advisory: no provider call."""
    return [
        *veriflow_command(),
        "--state-dir",
        str(state),
        "run-pipeline-from-csv",
        str(intake),
        "--input-root",
        str(input_root),
        "--advisory-config",
        str(config),
        "--replay",
        str(replay),
        "--joern-home",
        str(joern_home),
        "--output-dir",
        str(output),
        "--no-check-connectivity",
    ]


PIPELINE_SETTINGS = {
    "command": "run-pipeline-from-csv",
    "advisory": "replay adapter; no provider call and no live model",
    "llm_discovery": False,
    "note": (
        "Every other option keeps its current CSV pipeline default (unmetered, degraded "
        "evidence allowed, ungated triage, shared CPG, 2048 MB Joern heap). Fleet policy "
        "does not inherit these defaults."
    ),
}


def write_inputs(directory, repository, source, classification):
    """A one-row intake CSV and a replay advisory config that allows this classification."""
    intake = directory / "intake.csv"
    with intake.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["repo_id", "source_type", "source_uri", "owner", "classification"])
        writer.writerow([repository.repo_id, "pvc", str(source), repository.owner, classification])
    config = directory / "replay-config.json"
    config.write_text(
        json.dumps(
            {
                "provider": "replay",
                "model": "fleet-measurement-replay",
                "allowed_classifications": [classification],
                "input_micro_usd_per_1k": 0,
                "output_micro_usd_per_1k": 0,
            }
        )
    )
    replay = directory / "replay-response.json"
    replay.write_text(json.dumps(REPLAY_RESPONSE))
    return intake, config, replay


def read_json(path):
    try:
        if path.is_symlink() or not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def repository_summary(output):
    for path in sorted(output.glob("*/summary.json")):
        doc = read_json(path)
        if isinstance(doc, dict) and doc.get("report_kind") == "pipeline_repository_summary":
            return doc
    return None


def log_facts(output):
    path = output / "pipeline.log"
    if not path.is_file():
        return None, None
    with path.open(encoding="utf-8", errors="replace") as lines:
        timing = from_log(lines)
    retries = 0
    with path.open(encoding="utf-8", errors="replace") as lines:
        for line in lines:
            with contextlib.suppress(ValueError):
                event = json.loads(line)
                if isinstance(event, dict) and event.get("status") in RETRY_STATUSES:
                    retries += 1
    return timing, retries


def profile_times(summary):
    seconds = {
        step["step"][len("scan ") :]: step.get("duration_seconds")
        for step in summary.get("steps") or []
        if isinstance(step.get("step"), str) and step["step"].startswith("scan ")
    }
    return [
        {
            "profile": label,
            "status": entry.get("status"),
            "action": entry.get("action"),
            "analysis_status": entry.get("analysis_status"),
            "seconds": seconds.get(label),
        }
        for entry in summary.get("profiles") or []
        for label in [f"{entry.get('language')}/{entry.get('discovery_profile')}"]
    ]


def expected_check(repository, profiles):
    if repository.expected_profiles is None:
        return None
    actual = {item["profile"] for item in profiles}
    expected = set(repository.expected_profiles)
    return {"missing": sorted(expected - actual), "unexpected": sorted(actual - expected)}


def record_for(repository, mode, run, output, state, input_bytes):
    """One measurement record; any value the run did not produce is null and named unavailable."""
    unavailable = {
        "peak_temp_bytes_outside_state": "JVM and system temporary files outside the state "
        "directory are not measured",
        "peak_rss_bytes_total": "only the largest single process is reported, not the sum",
    }
    summary = repository_summary(output)
    timing, retries = log_facts(output)
    if summary is None:
        unavailable["pipeline_summary"] = "the run wrote no repository summary"
    if timing is None:
        unavailable["time_by_stage"] = "the run wrote no pipeline.log"
    profiles = profile_times(summary) if summary else []
    stats = (summary or {}).get("stats") or {}
    state_name = "timed_out" if run["timed_out"] else "measured" if summary else "process_failed"
    return {
        "repo_id": repository.repo_id,
        "mode": mode,
        "size_class": repository.size_class,
        "state": state_name,
        "exit_code": run["exit_code"],
        "pipeline_status": (summary or {}).get("status"),
        "failure": (summary or {}).get("failure"),
        "wall_seconds": run["wall_seconds"],
        "cpu_user_seconds": run["cpu_user_seconds"],
        "cpu_system_seconds": run["cpu_system_seconds"],
        "peak_rss_bytes_largest_process": run["peak_rss_bytes"],
        "disk": {
            "peak_state_bytes_sampled": run["peak_state_bytes"],
            "samples": run["disk_samples"],
            "final_state_bytes": tree_bytes(state),
            "final_cpg_bytes": tree_bytes(state / "scans" / "cpg"),
        },
        "input_bytes": input_bytes,
        "output_bytes": tree_bytes(output),
        "time_by_stage": (timing or {}).get("total"),
        "malformed_log_lines": (timing or {}).get("malformed_lines"),
        "profiles": profiles,
        "expected_profiles": expected_check(repository, profiles) if summary else None,
        "retries": retries,
        "provider_calls": stats.get("provider_calls_this_run"),
        "coverage": None
        if summary is None
        else {
            "detected_languages": summary.get("detected_languages"),
            "profiles_planned": stats.get("profiles_planned"),
            "profiles_scanned": stats.get("profiles_scanned"),
            "profiles_not_scanned": stats.get("profiles_not_scanned"),
            "coverage_gaps": len(summary.get("coverage_gaps") or []),
            "problems": len(summary.get("problems") or []),
        },
        "candidates": stats.get("candidates"),
        "unavailable": unavailable,
    }


def skipped(repository, state, reason):
    return {
        "repo_id": repository.repo_id,
        "mode": "cold",
        "size_class": repository.size_class,
        "state": state,
        "reason": reason,
    }


def measure_repository(repository, input_root, directory, joern_home, settings, argv_for):
    """Cold run in a new state directory, then an optional warm run that reuses it."""
    source = repository.source
    if source.kind != "archive":
        return [skipped(repository, "not_measured", "git acquisition is not measured in F00")]
    if repository.model_policy != "off":
        return [skipped(repository, "not_measured", "model use is not measured before F09")]
    path = input_root / source.source_uri
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(input_root)
    except (OSError, ValueError):
        return [skipped(repository, "input_missing", "archive is missing under the input root")]
    if path.is_symlink() or not resolved.is_file():
        return [skipped(repository, "input_missing", "archive is not a regular file")]
    if file_sha256(resolved) != source.archive_sha256:
        return [skipped(repository, "revision_mismatch", "archive SHA-256 differs from the pin")]
    directory.mkdir(parents=True)
    state = directory / "state"
    state.mkdir(mode=0o700)
    intake, config, replay = write_inputs(
        directory, repository, resolved, repository.classification
    )
    env = {**os.environ, "TMPDIR": str(state)}
    records = []
    for mode in ("cold", "warm") if settings["warm"] else ("cold",):
        run_dir = directory / mode
        run_dir.mkdir()
        output = run_dir / "output"
        run = execute(
            argv_for(state, intake, input_root, output, joern_home, config, replay),
            run_dir,
            state,
            settings["timeout_seconds"],
            settings["sample_seconds"],
            env,
        )
        records.append(record_for(repository, mode, run, output, state, resolved.stat().st_size))
    return records


def percentile(values, fraction):
    """Nearest-rank percentile of a non-empty list."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def summarize(values):
    if not values:
        return None
    return {
        "count": len(values),
        "mean": round(sum(values) / len(values), 3),
        "p50": percentile(values, 0.5),
        "p95": percentile(values, 0.95),
        "max": max(values),
    }


def eligibility(record):
    """Reasons a measured run is not the required scan workload; empty when it is.

    Partial status alone is no reason: bounded coverage gaps, unsupported languages and triage
    gaps are ordinary. A profile that was not scanned, or an expected profile that never ran,
    means the run did less work than the required workload.
    """
    reasons = []
    if record["state"] != "measured" or record["exit_code"] != 0:
        reasons.append("run_did_not_finish")
    if record.get("pipeline_status") not in USABLE_STATUSES or record.get("failure"):
        reasons.append("pipeline_failed")
    coverage = record.get("coverage") or {}
    if coverage.get("profiles_not_scanned"):
        reasons.append("profiles_not_scanned")
    if not coverage.get("profiles_scanned"):
        reasons.append("no_profile_scanned")
    if (record.get("expected_profiles") or {}).get("missing"):
        reasons.append("expected_profiles_missing")
    return reasons


def capacity(records, corpus, target_per_day, deadline_hours):
    """Arithmetic on cold runs that did the required scan work; never a capacity claim."""
    cold = [r for r in records if r["mode"] == "cold"]
    excluded = {}
    usable = []
    for record in cold:
        reasons = record.setdefault("estimate_exclusions", eligibility(record))
        if reasons:
            for reason in reasons:
                excluded[reason] = excluded.get(reason, 0) + 1
        else:
            usable.append(record)
    incomplete = [r for r in cold if r["estimate_exclusions"] and r["state"] == "measured"]
    limits = [
        "Arithmetic on sequential single-host runs; no queue, transfer, contention or retry "
        "overhead is included.",
        "Memory is the largest single process (CLI or one Joern JVM), not the sum.",
        "Warm runs reuse a local state directory; fleet workers do not share one yet.",
    ]
    if corpus == "fixture":
        limits.insert(0, "Fixture corpus: timings do not represent real repositories.")
    if len({r["repo_id"] for r in usable}) < REPRESENTATIVE_SAMPLE:
        limits.append(
            f"Fewer than {REPRESENTATIVE_SAMPLE} repositories; the representative corpus "
            "remains an F14 prerequisite."
        )
    if excluded:
        limits.append(
            "Runs that did not scan every planned or expected profile are excluded; their "
            "time is reported separately under incomplete_runs."
        )
    wall = summarize([r["wall_seconds"] for r in usable])
    estimate = {
        "basis": (
            f"{corpus} corpus, cold runs that finished and scanned every planned and expected "
            "profile; partial status from coverage or triage gaps is included"
        ),
        "target_repositories_per_day": target_per_day,
        "runs_considered": len(cold),
        "runs_used": len(usable),
        "excluded_by_reason": dict(sorted(excluded.items())),
        "status_counts": {
            status: sum(1 for r in cold if str(r.get("pipeline_status")) == status)
            for status in sorted({str(r.get("pipeline_status")) for r in cold})
        },
        "wall_seconds": wall,
        "cpu_seconds": summarize(
            [round(r["cpu_user_seconds"] + r["cpu_system_seconds"], 3) for r in usable]
        ),
        "peak_rss_bytes_largest_process": max(
            (r["peak_rss_bytes_largest_process"] for r in usable), default=None
        ),
        "peak_state_bytes_sampled": max(
            (r["disk"]["peak_state_bytes_sampled"] for r in usable), default=None
        ),
        "incomplete_runs": {
            "note": "Measured but not the required workload; not used for workers",
            "wall_seconds": summarize([r["wall_seconds"] for r in incomplete]),
        },
        "concurrent_workers": None,
        "limits": limits,
    }
    if wall is None:
        estimate["unavailable"] = "no cold run did the required scan work"
        return estimate
    estimate["concurrent_workers"] = [
        {
            "deadline_hours": hours,
            "from_mean": math.ceil(target_per_day * wall["mean"] / (hours * 3600)),
            "from_p95": math.ceil(target_per_day * wall["p95"] / (hours * 3600)),
        }
        for hours in deadline_hours
    ]
    return estimate


def git_identity(root):
    def git(*args):
        try:
            done = subprocess.run(
                ["git", *args], cwd=root, capture_output=True, text=True, timeout=30
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return done.stdout.strip() if done.returncode == 0 else None

    commit = git("rev-parse", "HEAD")
    status = git("status", "--porcelain")
    return {"commit": commit, "dirty": None if status is None else bool(status)}


def environment(joern_home):
    from veriflow import joern
    from veriflow.joern_cpg import tool_fingerprint

    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "source": git_identity(Path(__file__).resolve().parent),
        "joern_version": joern.VERSION,
        "joern_tool_fingerprint": tool_fingerprint(joern_home),
        "container_image": None,
    }


def folder(repo_id):
    return re.sub(r"[^A-Za-z0-9._-]", "_", repo_id)


def measure(
    manifest_path,
    input_root,
    output,
    joern_home,
    *,
    warm=True,
    timeout_seconds=7200,
    sample_seconds=5.0,
    target_per_day=1000,
    deadline_hours=(24.0,),
    argv_for=pipeline_argv,
    identify=environment,
):
    """Measure every manifest repository in order and write measurements.json under output."""
    manifest, digest = read_manifest(manifest_path)
    input_root = Path(input_root).resolve(strict=True)
    # The pipeline runs with its run directory as cwd, so every path it gets is absolute.
    joern_home = Path(joern_home).resolve()
    if not joern_home.is_dir():
        raise VeriFlowError("Joern home is not a directory")
    output = Path(output).absolute()
    if output.exists():
        raise VeriFlowError("Output directory already exists")
    output.mkdir(parents=True, mode=0o700)
    settings = {
        "warm": warm,
        "timeout_seconds": timeout_seconds,
        "sample_seconds": sample_seconds,
    }
    started_at = datetime.now(UTC).isoformat(timespec="seconds")
    records = []
    for repository in manifest.repositories:
        records.extend(
            measure_repository(
                repository,
                input_root,
                output / "runs" / folder(repository.repo_id),
                joern_home,
                settings,
                argv_for,
            )
        )
    # Rows never run (input missing, not measured) have no timing and no estimate verdict.
    measured = [r for r in records if "wall_seconds" in r]
    doc = {
        "schema_version": "1",
        "report_kind": "fleet_measurement",
        "started_at": started_at,
        "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "manifest_sha256": digest,
        "corpus": manifest.corpus,
        "repositories": len(manifest.repositories),
        "environment": identify(joern_home),
        "pipeline": PIPELINE_SETTINGS,
        "settings": settings,
        "records": records,
        "capacity_estimate": capacity(measured, manifest.corpus, target_per_day, deadline_hours),
        "security_verdict": "not_adjudicated",
        "interpretation": INTERPRETATION,
    }
    (output / "measurements.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return doc


def remove_state(output):
    """Delete the per-repository state directories of a finished measurement; keeps the logs."""
    for state in Path(output).glob("runs/*/state"):
        if state.is_dir() and not state.is_symlink():
            shutil.rmtree(state)
