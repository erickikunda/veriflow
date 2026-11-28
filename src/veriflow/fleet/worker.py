"""The trusted worker loop: claim, stage, run, renew, report progress, upload and publish.

Heartbeats run on their own thread and never wait for scanner output. A worker that loses its
lease, or cannot renew it before it expires, stops its runner and publishes nothing.
"""

import io
import json
import shutil
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

from veriflow.fleet.artifacts import AttemptScope, AttemptTransfer
from veriflow.fleet.contracts import (
    FailureCategory,
    Phase,
    ProgressUpdate,
    ResultManifest,
    digest,
)
from veriflow.fleet.policies import execution_plan
from veriflow.fleet.publication import ArtifactAccess, Publisher, VerifiedObject
from veriflow.fleet.queue import QueueService, log_path
from veriflow.fleet.runner import ARCHIVE_SUFFIX, RunnerFailure, RunnerRequest, RunnerResult
from veriflow.fleet.schemas import MAX_LOG_BYTES, MAX_LOG_ENTRIES, MAX_LOG_MESSAGE, ContractRejected

READ_LIMIT = 1024 * 1024
LOG_FLUSH_SECONDS = 30
# Pipeline event fields that are safe in a log message: counts, states and names, no text.
SAFE_FIELDS = (
    "action",
    "analysis_status",
    "candidates",
    "detected_languages",
    "duration_seconds",
    "profiles",
    "reason",
    "status_of_repo",
    "triage_calls",
)
STATES = {"started": "running", "completed": "completed", "failed": "failed", "skipped": "skipped"}


@dataclass(frozen=True)
class WorkerSettings:
    owner: str
    workspace_root: Path
    resource_classes: tuple[str, ...]
    capabilities: tuple[str, ...] = ()
    retained_root: Path | None = None
    retained_integrations: tuple[str, ...] = ()
    idle_seconds: float = 5.0
    tick_seconds: float = 0.5
    progress_seconds: float = 5.0
    stop_grace_seconds: int = 10
    drain_grace_seconds: int = 300
    keep_failed_workspaces: bool = False


def tool_identity(catalog):
    """Scanner identity of this worker build; it is part of every result manifest."""
    try:
        version = metadata.version("veriflow")
    except metadata.PackageNotFoundError:  # pragma: no cover - always installed
        version = "unknown"
    return digest(
        {
            "veriflow": version,
            "joern": catalog.tools.joern_version,
            "image_digest": catalog.tools.image_digest,
            "profile_catalog_sha256": catalog.profile_catalog_sha256,
        }
    )


def phase_of(step):
    if step in {"initialize", "preflight", "import", "budget", "verify input", "acquire"}:
        return Phase.ACQUIRE_VERIFY
    if step == "select":
        return Phase.SELECT
    if step.startswith("scan "):
        return Phase.SCAN
    if step.startswith(("triage", "discovery", "llm discovery")):
        return Phase.MODEL
    if step.startswith("export") or step in {"summary", "runner"}:
        return Phase.PUBLISH
    return None


def profile_of(step):
    if not step.startswith("scan ") or "/" not in step:
        return None, None
    language, _, profile = step[5:].partition("/")
    return language, profile


def safe_message(event):
    parts = [str(event.get("step")), str(event.get("status"))]
    for key in SAFE_FIELDS:
        value = event.get(key)
        if value is None:
            continue
        if isinstance(value, list):
            value = ",".join(str(item) for item in value[:20])
        parts.append(f"{key}={value}")
    message = " ".join(parts)
    truncated = len(message) > MAX_LOG_MESSAGE
    return message[:MAX_LOG_MESSAGE], truncated


class Tail:
    """New complete JSON lines of the runner's step log, read in bounded steps."""

    def __init__(self, path):
        self.path, self.offset, self.partial = path, 0, b""

    def read(self):
        try:
            with self.path.open("rb") as handle:
                handle.seek(self.offset)
                data = handle.read(READ_LIMIT)
        except FileNotFoundError:
            return []
        self.offset += len(data)
        lines = (self.partial + data).split(b"\n")
        self.partial = lines.pop()
        events = []
        for line in lines:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and isinstance(event.get("step"), str):
                events.append(event)
        return events


class Attempt:
    """Live state of one claimed attempt, shared with the heartbeat thread."""

    def __init__(self, claim):
        self.claim = claim
        self.scope = AttemptScope.from_claim(claim)
        self.authority = self.scope.authority
        self.lost = threading.Event()
        self.cancel = threading.Event()
        self.done = threading.Event()
        self.sequence = 0
        self.cursor = 0
        self.chunk = 0
        self.entries = []
        self.pending = []
        self.flushed_at = time.monotonic()
        self.total_profiles = None
        self.finished_profiles = 0


class Worker:
    def __init__(self, queue, store, backend, config, settings, *, clock=time.monotonic):
        self.queue = queue
        self.store = store
        self.backend = backend
        self.config = config
        self.settings = settings
        self.root = config.artifact_backend.prefix
        self.transfer = AttemptTransfer(store, self.root)
        self.publisher = Publisher(queue, store, self.root)
        self.access = ArtifactAccess(queue.bind, store, queue.clock)
        self.clock = clock
        self.draining = threading.Event()
        self.drain_started = None
        self.tool_identity = tool_identity(config.catalog)
        self.heartbeat_seconds = max(1.0, queue.settings.lease_seconds / 3)

    # Loop

    def drain(self):
        """Stop claiming; the current attempt finishes or is abandoned after the grace period."""
        if not self.draining.is_set():
            self.drain_started = self.clock()
            self.draining.set()

    def run(self, stop=None, max_jobs=None, sleep=time.sleep):
        stop = stop or threading.Event()
        outcomes = []
        while not stop.is_set() and not self.draining.is_set():
            if max_jobs is not None and len(outcomes) >= max_jobs:
                break
            outcome = self.run_once()
            if outcome is None:
                sleep(self.settings.idle_seconds)
                continue
            outcomes.append(outcome)
        return outcomes

    def run_once(self):
        """Claim and run one attempt; None when no work is eligible."""
        if self.draining.is_set():
            return None
        claim = self.queue.claim(
            self.settings.owner, self.settings.capabilities, self.settings.resource_classes
        )
        if claim is None:
            return None
        attempt = Attempt(claim)
        workspace = self.settings.workspace_root / claim.attempt.attempt_id
        workspace.mkdir(mode=0o700, parents=True)
        heartbeat = threading.Thread(target=self._heartbeat, args=(attempt,), daemon=True)
        heartbeat.start()
        outcome = "internal"
        try:
            outcome = self._execute(attempt, workspace)
            return outcome
        finally:
            attempt.done.set()
            heartbeat.join(timeout=self.heartbeat_seconds + 5)
            if outcome == "succeeded" or not self.settings.keep_failed_workspaces:
                shutil.rmtree(workspace, ignore_errors=True)

    # Heartbeat

    def _heartbeat(self, attempt):
        last_ok = self.clock()
        lease = self.queue.settings.lease_seconds
        while not attempt.done.wait(self.heartbeat_seconds):
            try:
                answer = self.queue.heartbeat(attempt.authority)
            except ContractRejected:
                attempt.lost.set()
                return
            except Exception:
                # The database may be briefly unreachable. Fence ourselves before the lease
                # could have expired, so a reclaimed job never has two live runners.
                if self.clock() - last_ok > lease - self.heartbeat_seconds:
                    attempt.lost.set()
                    return
                continue
            last_ok = self.clock()
            if answer.cancel_requested:
                attempt.cancel.set()

    # Execution

    def _execute(self, attempt, workspace):
        claim = attempt.claim
        try:
            self._stage_inputs(attempt, workspace)
        except ContractRejected as exc:
            if exc.code == "lost_authority":
                return "lost"
            return self._fail(attempt, FailureCategory.ARTIFACT_INVALID, "input_unavailable")
        self._write_request(claim, workspace)
        handle = self.backend.start(claim, workspace)
        deadline = self.clock() + claim.policy_settings.deadlines.overall_deadline_seconds
        tail = Tail(workspace / "output" / "pipeline.log")
        sent_at = self.clock()
        stop = None
        while True:
            code = self.backend.poll(handle)
            events = tail.read()
            self._record(attempt, events)
            if events or self.clock() - sent_at >= self.settings.progress_seconds:
                self._send(attempt)
                sent_at = self.clock()
            self._flush_logs(attempt, force=False)
            if code is not None:
                break
            if attempt.lost.is_set():
                stop = "lost"
            elif attempt.cancel.is_set():
                stop = "cancelled"
            elif self.clock() > deadline:
                stop = "deadline"
            elif (
                self.draining.is_set()
                and self.clock() - self.drain_started > self.settings.drain_grace_seconds
            ):
                stop = "draining"
            if stop is not None:
                self.backend.stop(handle, self.settings.stop_grace_seconds)
                break
            time.sleep(self.settings.tick_seconds)
        self._record(attempt, tail.read())
        if not attempt.lost.is_set():
            self._send(attempt)
            self._flush_logs(attempt, force=True)
        if stop == "lost" or attempt.lost.is_set():
            return "lost"
        if stop == "cancelled":
            return self._fail(attempt, FailureCategory.CANCELLED, "cancel_requested")
        if stop == "deadline":
            return self._fail(attempt, FailureCategory.DEADLINE_EXCEEDED, "overall_deadline")
        if stop == "draining":
            return self._fail(attempt, FailureCategory.INTERNAL, "worker_draining")
        if code != 0:
            return self._runner_failed(attempt, workspace)
        return self._publish(attempt, workspace)

    def _stage_inputs(self, attempt, workspace):
        """Verified input bytes through grants; nothing is read outside the live claim."""
        (workspace / "input").mkdir(mode=0o700)
        claim = attempt.claim
        if claim.input.kind != "scan":
            return
        archive = f"source{ARCHIVE_SUFFIX[claim.input.archive.media_type]}"
        for reference, name in (
            (claim.input.archive, archive),
            (claim.input.receipt, "receipt.json"),
        ):
            grant = self.access.grant(attempt.authority, reference.artifact_id)
            with (workspace / "input" / name).open("xb") as target:
                for chunk in self.access.grant_content(attempt.authority, grant.grant_id):
                    target.write(chunk)

    def _write_request(self, claim, workspace):
        plan = execution_plan(claim.policy_settings, self.config.catalog)
        request = RunnerRequest.model_validate(
            {
                "claim": claim.model_dump(mode="json"),
                "expected_profiles": QueueService.expected_profiles(claim.policy_settings)
                if claim.job.stage == "repository_scan"
                else [],
                "pipeline": plan.pipeline,
                "joern_home": self.backend.joern_home,
                "retained_root": None
                if self.settings.retained_root is None
                else str(self.settings.retained_root),
                "retained_integrations": list(self.settings.retained_integrations),
                "tool_identity": self.tool_identity,
            },
            strict=False,
        )
        (workspace / "request.json").write_text(request.model_dump_json())

    def _fail(self, attempt, category, reason_code):
        try:
            self.queue.fail(attempt.authority, category, reason_code)
        except ContractRejected:
            return "lost"
        return category.value

    def _runner_failed(self, attempt, workspace):
        try:
            failure = RunnerFailure.model_validate_json((workspace / "failure.json").read_bytes())
        except (OSError, ValueError):
            return self._fail(attempt, FailureCategory.INTERNAL, "runner_exited")
        return self._fail(attempt, failure.category, failure.reason_code)

    # Publication

    def _publish(self, attempt, workspace):
        claim = attempt.claim
        try:
            result = RunnerResult.model_validate_json((workspace / "result.json").read_bytes())
        except (OSError, ValueError):
            return self._fail(attempt, FailureCategory.INTERNAL, "runner_result_invalid")
        base = workspace / "output" / result.root if result.root else workspace / "output"
        try:
            for item in result.files:
                path = base / item.path
                if path.is_symlink() or not path.is_file():
                    return self._fail(attempt, FailureCategory.ARTIFACT_INVALID, "file_missing")
                with path.open("rb") as handle:
                    self.transfer.put(attempt.scope, item.path, handle, item.length)
            manifest = ResultManifest.model_validate(
                {
                    "tenant_id": claim.job.tenant_id,
                    "scan_id": claim.job.scan_id,
                    "job_id": claim.job.job_id,
                    "attempt_id": claim.attempt.attempt_id,
                    "generation": claim.attempt.generation,
                    "execution_epoch": claim.attempt.execution_epoch,
                    "input": result.input.model_dump(mode="json"),
                    "policy_digest": claim.policy_digest,
                    "tool_identity": self.tool_identity,
                    "local_ids": result.local_ids,
                    "files": [item.model_dump(mode="json") for item in result.files],
                    "expected_profiles": list(result.expected_profiles),
                    "coverage": [item.model_dump(mode="json") for item in result.coverage],
                },
                strict=False,
            )
            if attempt.lost.is_set():
                return "lost"
            self.publisher.publish(attempt.scope, manifest)
        except ContractRejected as exc:
            if exc.code in {"lost_authority", "result_already_accepted"}:
                return "lost"
            return self._fail(attempt, FailureCategory.ARTIFACT_INVALID, exc.code)
        return "succeeded"

    # Progress and logs

    def _record(self, attempt, events):
        claim = attempt.claim
        for event in events:
            step, status = event["step"], event.get("status")
            phase = phase_of(step)
            if phase is None:
                continue
            if (
                step == "select"
                and status == "completed"
                and isinstance(event.get("profiles"), int)
            ):
                attempt.total_profiles = event["profiles"]
            message, truncated = safe_message(event)
            language, profile = profile_of(step)
            attempt.cursor += 1
            attempt.entries.append(
                {
                    "cursor": attempt.cursor,
                    "at": event.get("ts"),
                    "attempt_id": claim.attempt.attempt_id,
                    "phase": phase.value,
                    "profile_id": f"{language}/{profile}" if language else None,
                    "severity": "error" if status == "failed" else "info",
                    "message": message,
                    "truncated": truncated,
                }
            )
            state = STATES.get(status)
            if state is None:
                continue
            if phase == Phase.SCAN and state in {"completed", "failed", "skipped"}:
                attempt.finished_profiles += 1
            counted = phase == Phase.SCAN and attempt.total_profiles is not None
            attempt.sequence += 1
            try:
                update = ProgressUpdate.model_validate(
                    {
                        "scan_id": claim.job.scan_id,
                        "job_id": claim.job.job_id,
                        "attempt_id": claim.attempt.attempt_id,
                        "generation": claim.attempt.generation,
                        "execution_epoch": claim.attempt.execution_epoch,
                        "sequence": attempt.sequence,
                        "phase": phase.value,
                        "language": language,
                        "profile": profile,
                        "state": state,
                        "observed_at": observed(event.get("ts")),
                        "completed_units": min(attempt.finished_profiles, attempt.total_profiles)
                        if counted
                        else None,
                        "total_units": attempt.total_profiles if counted else None,
                        "unit": "profiles" if counted else None,
                    },
                    strict=False,
                )
            except ValueError:
                attempt.sequence -= 1
                continue
            attempt.pending.append(update)

    def _send(self, attempt):
        pending = attempt.pending
        while pending and not attempt.lost.is_set():
            batch, pending = pending[:100], pending[100:]
            try:
                self.queue.progress(attempt.authority, batch)
            except ContractRejected:
                attempt.lost.set()
                pending = []
            except Exception:
                # Progress is not authority: a lost batch is retried later or superseded.
                pending = batch + pending
                break
        attempt.pending = pending

    def _flush_logs(self, attempt, force):
        if not attempt.entries or attempt.lost.is_set():
            return
        if (
            not force
            and len(attempt.entries) < MAX_LOG_ENTRIES
            and (self.clock() - attempt.flushed_at < LOG_FLUSH_SECONDS)
        ):
            return
        while attempt.entries:
            batch, size = [], 0
            for entry in attempt.entries[:MAX_LOG_ENTRIES]:
                line = (json.dumps(entry, sort_keys=True) + "\n").encode()
                if batch and size + len(line) > MAX_LOG_BYTES:
                    break
                batch.append(line)
                size += len(line)
            number = attempt.chunk + 1
            data = b"".join(batch)
            try:
                staged = self.transfer.put(attempt.scope, log_path(number), io.BytesIO(data), size)
                if not self.transfer.verify(staged):
                    return
                self.queue.log_chunk(
                    attempt.authority,
                    number,
                    attempt.entries[0]["cursor"],
                    attempt.entries[len(batch) - 1]["cursor"],
                    len(batch),
                    VerifiedObject(
                        log_path(number), staged.key, staged.version, staged.sha256, staged.length
                    ),
                )
            except ContractRejected as exc:
                if exc.code == "lost_authority":
                    attempt.lost.set()
                return
            except Exception:
                return
            attempt.chunk = number
            attempt.entries = attempt.entries[len(batch) :]
            attempt.flushed_at = self.clock()


def observed(value):
    try:
        found = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return datetime.now(UTC)
    return found if found.tzinfo else found.replace(tzinfo=UTC)
