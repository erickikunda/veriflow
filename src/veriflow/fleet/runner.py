"""One attempt in a private workspace: a request file in, a result or failure file out.

The runner has no database, object store or network credentials. It reads its verified inputs
from the workspace, runs the existing single-repository pipeline with a private SQLite state,
and writes result.json (files, coverage, input identity) or failure.json. The worker uploads
and publishes; the runner never does.
"""

import hashlib
import json
import os
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, ValidationError

from veriflow.domain import VeriFlowError
from veriflow.fleet.contracts import (
    MAX_MANIFEST_FILES,
    CoverageRecord,
    FailureCategory,
    InputIdentity,
    ManifestFile,
    ProfileId,
    Sha256,
    Strict,
)
from veriflow.fleet.schemas import ClaimResponse

SCHEMA_VERSION = "1"
ARCHIVE_SUFFIX = {
    "application/zip": ".zip",
    "application/x-tar": ".tar",
    "application/gzip": ".tar.gz",
}
SUFFIX_TYPE = {
    ".zip": "application/zip",
    ".tar": "application/x-tar",
    ".tar.gz": "application/gzip",
}
REPORT_TYPES = {
    ".json": "application/json",
    ".md": "text/markdown",
    ".html": "text/html",
    ".csv": "text/csv",
    ".sarif": "application/sarif+json",
}
# Workspace files that stay local: the intake CSV names workspace paths; logs go as chunks.
LOCAL_ONLY = {"intake.csv", "steps.log", "pipeline.log"}
NO_LANGUAGE = "No recognized source language"


class RunnerRequest(Strict):
    schema_version: Literal["1"] = SCHEMA_VERSION
    claim: ClaimResponse
    expected_profiles: tuple[ProfileId, ...] = Field(max_length=256)
    pipeline: dict
    joern_home: Annotated[str, Field(min_length=1, max_length=1024)]
    retained_root: Annotated[str, Field(min_length=1, max_length=1024)] | None = None
    retained_integrations: tuple[str, ...] = ()
    tool_identity: Sha256


class RunnerResult(Strict):
    schema_version: Literal["1"] = SCHEMA_VERSION
    input: InputIdentity
    # Directory under output/ that the file paths are relative to ("" for output/ itself).
    root: Annotated[str, Field(max_length=100, pattern=r"^[A-Za-z0-9._-]*$")] = ""
    files: tuple[ManifestFile, ...] = Field(max_length=MAX_MANIFEST_FILES)
    expected_profiles: tuple[ProfileId, ...]
    coverage: tuple[CoverageRecord, ...]
    local_ids: dict[str, str]
    candidates: int = Field(ge=0)
    summary_status: Literal["completed", "partial", "failed", "not_applicable"]


class RunnerFailure(Strict):
    schema_version: Literal["1"] = SCHEMA_VERSION
    category: FailureCategory
    reason_code: Annotated[str, Field(pattern=r"^[a-z_]{1,64}$")]


class Failed(Exception):
    def __init__(self, category, reason_code):
        super().__init__(reason_code)
        self.category, self.reason_code = FailureCategory(category), reason_code


def now():
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class EventLog:
    """The same JSON-lines shape as the pipeline log, for steps the runner owns."""

    def __init__(self, path):
        self.path = path

    def write(self, **event):
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"ts": now(), **event}, sort_keys=True) + "\n")


def file_sha256(path):
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def describe(path, relative, media_type, access):
    return ManifestFile(
        path=relative,
        sha256=file_sha256(path),
        length=path.stat().st_size,
        media_type=media_type,
        access=access,
    )


def local_id(attempt_id, key):
    """A fleet-namespaced ID for one local record of this attempt."""
    return "loc-" + hashlib.sha256(f"{attempt_id}:{key}".encode()).hexdigest()[:40]


# Acquisition: retained archives only until the F07 integrations exist.


def acquire(request, workspace, log):
    source = request.claim.input.source
    if source.kind != "retained" or source.integration_id not in request.retained_integrations:
        raise Failed("input_rejected", "integration_not_available")
    if request.retained_root is None:
        raise Failed("input_rejected", "integration_not_available")
    suffix = next(
        (s for s in (".tar.gz", ".tgz", ".tar", ".zip") if source.locator.endswith(s)), None
    )
    if suffix is None:
        raise Failed("input_rejected", "unsupported_archive_type")
    suffix = ".tar.gz" if suffix == ".tgz" else suffix
    from veriflow.artifacts import open_scoped_source

    root = Path(request.retained_root)
    output = workspace / "output"
    target = output / f"source{suffix}"
    limit = request.claim.input.max_archive_bytes
    log.write(step="acquire", status="started")
    try:
        with open_scoped_source(str(root.resolve() / source.locator), root) as handle:
            total = 0
            with target.open("xb") as copy:
                for block in iter(lambda: handle.read(1024 * 1024), b""):
                    total += len(block)
                    if total > limit:
                        raise Failed("input_rejected", "archive_too_large")
                    copy.write(block)
    except (OSError, VeriFlowError):
        raise Failed("input_rejected", "retained_archive_unavailable") from None
    if total == 0:
        raise Failed("input_rejected", "archive_empty")
    archive = describe(target, target.name, SUFFIX_TYPE[suffix], "source")
    receipt = {
        "schema_version": "1",
        "kind": "retained",
        "integration_id": source.integration_id,
        "locator": source.locator,
        "archive_sha256": archive.sha256,
        "size": archive.length,
        "limitations": [
            "Retained development archive; no remote history or signature is authenticated",
            "Archive contents must pass offline intake validation in the scan stage",
        ],
    }
    receipt_path = output / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    log.write(step="acquire", status="completed", size=archive.length)
    return RunnerResult(
        input=InputIdentity(kind="archive", sha256=archive.sha256),
        files=(archive, describe(receipt_path, "receipt.json", "application/json", "report")),
        expected_profiles=(),
        coverage=(),
        local_ids={},
        candidates=0,
        summary_status="not_applicable",
    )


# Repository scan through the existing CSV pipeline.


def coverage(expected, summary):
    """An outcome for every expected profile; a missing profile is never left out."""
    found = {}
    for entry in summary.get("profiles") or []:
        profile_id = f"{entry['language']}/{entry['discovery_profile']}"
        status = entry.get("status")
        # Joern attempts end "partial" by design (bounded profile discovery); the pipeline
        # marks only usable attempts "scanned", so a scanned profile completed its run.
        if status == "scanned":
            outcome, reason = "completed", None
        elif status == "unsupported_language":
            outcome, reason = "unsupported", "unsupported_language"
        else:
            outcome, reason = (
                "failed",
                status if status in {"scope_error", "scan_error"} else ("scan_failed"),
            )
        if entry.get("export_error"):
            outcome, reason = "failed", "report_not_published"
        found[profile_id] = (outcome, reason)
    detected = set(summary.get("detected_languages") or [])
    records = []
    for profile_id in expected:
        language = profile_id.split("/", 1)[0]
        outcome, reason = found.get(
            profile_id,
            ("skipped", "language_not_detected" if language not in detected else "not_planned"),
        )
        records.append(
            CoverageRecord.model_validate(
                {"profile_id": profile_id, "outcome": outcome, "reason_code": reason}, strict=False
            )
        )
    return tuple(records)


def report_files(directory):
    """Exported report files under the repository directory, in a stable order."""
    found = []
    for path in sorted(directory.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.name in LOCAL_ONLY:
            continue
        suffix = "".join(path.suffixes[-1:])
        media = REPORT_TYPES.get(suffix)
        if media is None:
            continue
        found.append(describe(path, path.relative_to(directory).as_posix(), media, "report"))
    if len(found) > MAX_MANIFEST_FILES:
        raise Failed("artifact_invalid", "too_many_report_files")
    return found


def scan(request, workspace, log):
    from veriflow.csv_pipeline import PipelineOptions, run_pipeline
    from veriflow.persistence import Store

    claim = request.claim
    settings = claim.policy_settings
    if settings.model_mode != "off":
        raise Failed("input_rejected", "model_use_not_available")
    archive_ref = claim.input.archive
    archive = workspace / "input" / f"source{ARCHIVE_SUFFIX[archive_ref.media_type]}"
    log.write(step="verify input", status="started")
    if not archive.is_file() or archive.is_symlink() or file_sha256(archive) != archive_ref.sha256:
        raise Failed("artifact_invalid", "input_digest_mismatch")
    log.write(step="verify input", status="completed")
    repo_id = claim.job.scan_id
    input_root = (workspace / "input").resolve()
    archive = input_root / archive.name
    intake = workspace / "intake.csv"
    intake.write_text(
        "repo_id,source_type,source_uri,owner,classification,sha256\n"
        f"{repo_id},pvc,{archive},fleet,{settings.classifications[0]},{archive_ref.sha256}\n"
    )
    options = PipelineOptions(
        config=None,
        adapter=None,
        joern_home=Path(request.joern_home),
        advisory=False,
        profiles=frozenset(request.expected_profiles),
        **request.pipeline,
    )
    output = workspace / "output"
    store = Store(workspace / "state")
    result = run_pipeline(store, intake, input_root, output, options, echo=lambda _: None)
    repository = result["repositories"][0]
    directory = output / repository["directory"]
    summary = json.loads((directory / "summary.json").read_text())
    failure = summary.get("failure")
    if failure:
        if failure.get("step") in {"preflight", "import"}:
            raise Failed("input_rejected", "intake_rejected")
        if not (failure.get("step") == "select" and NO_LANGUAGE in (failure.get("error") or "")):
            raise Failed("tool_failed", f"pipeline_{safe_step(failure.get('step'))}")
    ids = {"run": summary.get("run_id"), "snapshot": summary.get("snapshot_id")}
    local_ids = {
        f"{kind}:{value}": local_id(claim.attempt.attempt_id, f"{kind}:{value}")
        for kind, value in ids.items()
        if value
    }
    for entry in summary.get("profiles") or []:
        for kind in ("attempt", "report"):
            value = entry.get(f"{kind}_id")
            if value:
                key = f"{kind}:{value}"
                local_ids[key] = local_id(claim.attempt.attempt_id, key)
    return RunnerResult(
        input=claim.input.identity,
        root=repository["directory"],
        files=tuple(report_files(directory)),
        expected_profiles=request.expected_profiles,
        coverage=coverage(request.expected_profiles, summary),
        local_ids=local_ids,
        candidates=summary["stats"]["candidates"],
        summary_status=summary["status"],
    )


def failure(category, reason_code):
    return RunnerFailure.model_validate(
        {"category": category, "reason_code": reason_code}, strict=False
    )


def safe_step(step):
    text = "".join(c if c.isalnum() else "_" for c in (step or "unknown").lower())
    return text.strip("_")[:40] or "unknown"


def run(workspace):
    """Run the request in workspace; returns the process exit code."""
    workspace = Path(workspace)
    output = workspace / "output"
    try:
        request = RunnerRequest.model_validate_json((workspace / "request.json").read_bytes())
    except (OSError, ValidationError):
        write(
            workspace / "failure.json",
            failure("internal", "bad_request"),
        )
        return 2
    output.mkdir(mode=0o700, exist_ok=True)
    log = EventLog(output / "pipeline.log")
    started = time.monotonic()
    try:
        if request.claim.job.stage == "acquire":
            result = acquire(request, workspace, log)
        else:
            result = scan(request, workspace, log)
    except Failed as exc:
        log.write(step="runner", status="failed", reason=exc.reason_code)
        write(
            workspace / "failure.json",
            failure(exc.category, exc.reason_code),
        )
        return 3
    except Exception as exc:
        # The type only: an exception message could carry a path or source text.
        log.write(step="runner", status="failed", reason="internal", error_type=type(exc).__name__)
        write(
            workspace / "failure.json",
            failure("internal", "runner_error"),
        )
        return 4
    log.write(step="runner", status="completed", seconds=round(time.monotonic() - started, 3))
    write(workspace / "result.json", result)
    return 0


def write(path, model):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(model.model_dump_json(indent=2))
    os.replace(temporary, path)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python -m veriflow.fleet.runner WORKSPACE", file=sys.stderr)
        return 2
    return run(argv[0])


def clean(workspace):
    shutil.rmtree(workspace, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
