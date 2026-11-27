"""Local SQLAlchemy persistence with explicit migrations and transaction control."""

import os
import sqlite3
import time
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    create_engine,
    event,
)
from sqlalchemy.engine import URL
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from veriflow.domain import VeriFlowError


class Base(DeclarativeBase):
    pass


class Repository(Base):
    __tablename__ = "repositories"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    owner: Mapped[str] = mapped_column(String(200))
    classification: Mapped[str] = mapped_column(String(100))


class ImportBatch(Base):
    __tablename__ = "imports"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    idempotency_key: Mapped[str] = mapped_column(String(200), unique=True)
    request_sha256: Mapped[str] = mapped_column(String(64))
    input_root: Mapped[str] = mapped_column(String(4096))
    created_at: Mapped[str] = mapped_column(String(40))


class ImportControl(Base):
    __tablename__ = "import_controls"
    __table_args__ = (UniqueConstraint("import_id", "request_key"),)
    import_id: Mapped[str] = mapped_column(ForeignKey("imports.id"), primary_key=True)
    revision: Mapped[int] = mapped_column(primary_key=True)
    state: Mapped[str] = mapped_column(String(20))
    request_key: Mapped[str] = mapped_column(String(200))
    reason: Mapped[str] = mapped_column(String(1000))
    created_at: Mapped[str] = mapped_column(String(40))


class Snapshot(Base):
    __tablename__ = "snapshots"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    repo_id: Mapped[str] = mapped_column(ForeignKey("repositories.id"))
    manifest: Mapped[dict] = mapped_column(JSON)


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    repo_id: Mapped[str] = mapped_column(ForeignKey("repositories.id"))
    state: Mapped[str] = mapped_column(String(30))
    profile: Mapped[str] = mapped_column(String(30))
    snapshot_id: Mapped[str | None] = mapped_column(ForeignKey("snapshots.id"))
    created_at: Mapped[str] = mapped_column(String(40))


class ImportItem(Base):
    __tablename__ = "import_items"
    __table_args__ = (UniqueConstraint("import_id", "row_number"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    import_id: Mapped[str] = mapped_column(ForeignKey("imports.id"), index=True)
    row_number: Mapped[int]
    state: Mapped[str] = mapped_column(String(30), index=True)
    spec: Mapped[dict | None] = mapped_column(JSON)
    run_id: Mapped[str | None] = mapped_column(ForeignKey("runs.id"))
    error: Mapped[str | None] = mapped_column(String(2000))
    attempts: Mapped[int] = mapped_column(default=0)


class SourceIndex(Base):
    __tablename__ = "source_indexes"
    __table_args__ = (UniqueConstraint("snapshot_id", "version"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("snapshots.id"))
    version: Mapped[str] = mapped_column(String(100))
    state: Mapped[str] = mapped_column(String(30))
    report: Mapped[dict | None] = mapped_column(JSON)


class IndexedFile(Base):
    __tablename__ = "indexed_files"
    __table_args__ = (UniqueConstraint("index_id", "path"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    index_id: Mapped[str] = mapped_column(ForeignKey("source_indexes.id"), index=True)
    path: Mapped[str] = mapped_column(String(512))
    result: Mapped[dict] = mapped_column(JSON)


class CodeqlAttempt(Base):
    __tablename__ = "codeql_attempts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    result: Mapped[dict] = mapped_column(JSON)


class ScanAttempt(Base):
    __tablename__ = "scan_attempts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    created_at: Mapped[str] = mapped_column(String(40))
    report: Mapped[dict] = mapped_column(JSON)


class Candidate(Base):
    __tablename__ = "candidates"
    __table_args__ = (UniqueConstraint("attempt_id", "fingerprint"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    attempt_id: Mapped[str] = mapped_column(ForeignKey("scan_attempts.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    evidence: Mapped[dict] = mapped_column(JSON)


class EvidenceBundle(Base):
    __tablename__ = "evidence_bundles"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    candidate_id: Mapped[str] = mapped_column(ForeignKey("candidates.id"), index=True)
    content: Mapped[dict] = mapped_column(JSON)


class TriageBudget(Base):
    __tablename__ = "triage_budgets"
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), primary_key=True)
    limit_micro_usd: Mapped[int] = mapped_column(BigInteger)
    max_requests: Mapped[int] = mapped_column(default=100, server_default="100")


class TriageCall(Base):
    __tablename__ = "triage_calls"
    __table_args__ = (UniqueConstraint("run_id", "request_key"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    bundle_id: Mapped[str] = mapped_column(ForeignKey("evidence_bundles.id"))
    request_key: Mapped[str] = mapped_column(String(200))
    request_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[str] = mapped_column(String(40))
    state: Mapped[str] = mapped_column(String(40))
    charged_micro_usd: Mapped[int] = mapped_column(BigInteger)
    result: Mapped[dict] = mapped_column(JSON)


class TriageCache(Base):
    """An evidence digest and the call whose decision may be reused; the gate always re-runs."""

    __tablename__ = "triage_cache"
    evidence_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    call_id: Mapped[str] = mapped_column(ForeignKey("triage_calls.id"))
    created_at: Mapped[str] = mapped_column(String(40))


class DiscoveryCall(Base):
    __tablename__ = "discovery_calls"
    __table_args__ = (UniqueConstraint("run_id", "request_key"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    attempt_id: Mapped[str] = mapped_column(ForeignKey("scan_attempts.id"), index=True)
    request_key: Mapped[str] = mapped_column(String(200))
    request_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[str] = mapped_column(String(40))
    state: Mapped[str] = mapped_column(String(40))
    charged_micro_usd: Mapped[int] = mapped_column(BigInteger)
    result: Mapped[dict] = mapped_column(JSON)


class PublishedReport(Base):
    __tablename__ = "published_reports"
    __table_args__ = (
        UniqueConstraint("run_id", "version"),
        UniqueConstraint("run_id", "input_digest"),
    )
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    version: Mapped[int]
    input_digest: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[str] = mapped_column(String(40))
    content: Mapped[dict] = mapped_column(JSON)


class OperatorReview(Base):
    __tablename__ = "operator_reviews"
    __table_args__ = (
        UniqueConstraint("candidate_id", "revision"),
        UniqueConstraint("candidate_id", "request_key"),
    )
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    candidate_id: Mapped[str] = mapped_column(ForeignKey("candidates.id"), index=True)
    bundle_id: Mapped[str] = mapped_column(ForeignKey("evidence_bundles.id"))
    revision: Mapped[int]
    request_key: Mapped[str] = mapped_column(String(200))
    request_sha256: Mapped[str] = mapped_column(String(64))
    content: Mapped[dict] = mapped_column(JSON)


class RuleDraft(Base):
    __tablename__ = "rule_drafts"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    candidate_id: Mapped[str] = mapped_column(ForeignKey("candidates.id"), index=True)
    created_at: Mapped[str] = mapped_column(String(40))
    state: Mapped[str] = mapped_column(String(30))
    content: Mapped[dict] = mapped_column(JSON)


class RuleRegistry(Base):
    __tablename__ = "rule_registries"
    __table_args__ = (UniqueConstraint("version"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    version: Mapped[int]
    created_at: Mapped[str] = mapped_column(String(40))
    content: Mapped[dict] = mapped_column(JSON)


class RuleApproval(Base):
    __tablename__ = "rule_approvals"
    __table_args__ = (
        UniqueConstraint("draft_id"),
        UniqueConstraint("request_key"),
    )
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    draft_id: Mapped[str] = mapped_column(ForeignKey("rule_drafts.id"), index=True)
    registry_id: Mapped[str] = mapped_column(ForeignKey("rule_registries.id"))
    request_key: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[str] = mapped_column(String(40))
    content: Mapped[dict] = mapped_column(JSON)


class ProfileDraft(Base):
    __tablename__ = "profile_drafts"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[str] = mapped_column(String(40))
    state: Mapped[str] = mapped_column(String(30))
    content: Mapped[dict] = mapped_column(JSON)


class ProfileApproval(Base):
    __tablename__ = "profile_approvals"
    __table_args__ = (UniqueConstraint("request_key"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    draft_id: Mapped[str] = mapped_column(ForeignKey("profile_drafts.id"), index=True)
    registry_id: Mapped[str] = mapped_column(ForeignKey("rule_registries.id"))
    request_key: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[str] = mapped_column(String(40))
    content: Mapped[dict] = mapped_column(JSON)


class ProfileTest(Base):
    __tablename__ = "profile_tests"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    draft_id: Mapped[str] = mapped_column(ForeignKey("profile_drafts.id"), index=True)
    created_at: Mapped[str] = mapped_column(String(40))
    passed: Mapped[bool]
    content: Mapped[dict] = mapped_column(JSON)


class BenchmarkScorecard(Base):
    __tablename__ = "benchmark_scorecards"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    dataset_id: Mapped[str] = mapped_column(String(100), index=True)
    created_at: Mapped[str] = mapped_column(String(40))
    content: Mapped[dict] = mapped_column(JSON)


class ApiToken(Base):
    """A PR-scan API caller; only the SHA-256 of the token is stored."""

    __tablename__ = "api_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    label: Mapped[str] = mapped_column(String(100))
    repo_patterns: Mapped[list] = mapped_column(JSON)
    may_comment: Mapped[bool] = mapped_column(Boolean)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer)
    disabled: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[str] = mapped_column(String(40))


class PrScanRequest(Base):
    """One API PR scan; the queue row and its final state."""

    __tablename__ = "pr_scan_requests"
    __table_args__ = (UniqueConstraint("token_id", "idempotency_key"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    token_id: Mapped[str] = mapped_column(ForeignKey("api_tokens.id"))
    idempotency_key: Mapped[str | None] = mapped_column(String(200))
    body_sha256: Mapped[str] = mapped_column(String(64))
    dedup_key: Mapped[str] = mapped_column(String(64), index=True)
    request_key: Mapped[str | None] = mapped_column(String(64), index=True)
    repository: Mapped[str] = mapped_column(String(400), index=True)
    number: Mapped[int] = mapped_column(Integer)
    pr_url: Mapped[str] = mapped_column(String(2048))
    request: Mapped[dict] = mapped_column(JSON)
    state: Mapped[str] = mapped_column(String(30), index=True)
    head_sha: Mapped[str | None] = mapped_column(String(64))
    veriflow_run_id: Mapped[str | None] = mapped_column(String(36))
    attempts: Mapped[int] = mapped_column(Integer)
    cancel_requested: Mapped[bool] = mapped_column(Boolean)
    reused_from: Mapped[str | None] = mapped_column(String(36))
    result_sha256: Mapped[str | None] = mapped_column(String(64))
    error: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[str] = mapped_column(String(40))
    started_at: Mapped[str | None] = mapped_column(String(40))
    finished_at: Mapped[str | None] = mapped_column(String(40))
    comment_state: Mapped[str | None] = mapped_column(String(30))
    comment_url: Mapped[str | None] = mapped_column(String(2048))


class PrComment(Base):
    """The one VeriFlow comment on a pull request and the run that last wrote it."""

    __tablename__ = "pr_comments"
    pull: Mapped[str] = mapped_column(String(420), primary_key=True)
    comment_id: Mapped[int | None] = mapped_column(BigInteger)
    comment_url: Mapped[str | None] = mapped_column(String(2048))
    last_run_id: Mapped[str | None] = mapped_column(String(36))
    last_run_created_at: Mapped[str | None] = mapped_column(String(40))
    last_head_sha: Mapped[str | None] = mapped_column(String(64))
    body_sha256: Mapped[str | None] = mapped_column(String(64))
    updated_at: Mapped[str] = mapped_column(String(40))


class PrScanEvent(Base):
    __tablename__ = "pr_scan_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(ForeignKey("pr_scan_requests.id"), index=True)
    created_at: Mapped[str] = mapped_column(String(40))
    kind: Mapped[str] = mapped_column(String(40))
    data: Mapped[dict] = mapped_column(JSON)


class Store:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.database = self.root / "veriflow.db"
        self.engine = create_engine(URL.create("sqlite", database=str(self.database)))

        @event.listens_for(self.engine, "connect")
        def configure(connection: sqlite3.Connection, _record):
            # SQLAlchemy owns BEGIN so DDL/reads participate in transactions too.
            connection.isolation_level = None
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA busy_timeout=5000")

        @event.listens_for(self.engine, "begin")
        def begin(connection):
            connection.exec_driver_sql("BEGIN")

        self.sessions = sessionmaker(self.engine, expire_on_commit=False)

    def initialize(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        with sqlite3.connect(self.database) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
        config = Config()
        config.set_main_option("script_location", str(files("veriflow") / "migrations"))
        with self.engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")

    def require_initialized(self) -> None:
        if not self.database.is_file():
            raise VeriFlowError("State is not initialized; run veriflow init first")

    @contextmanager
    def transaction(self):
        self.require_initialized()
        with self.sessions.begin() as session:
            yield session

    def close(self) -> None:
        self.engine.dispose()


WORKER_BUSY = "A local worker already owns this state directory"
# How long exclusive_worker waits by default in this process; see patient_workers.
_patience = 0.0


def patience() -> float:
    return _patience


@contextmanager
def patient_workers(seconds: float):
    """Inside, every exclusive_worker in this process waits up to seconds before failing.

    For a process whose threads take turns with the lock, such as a scan that pauses it.
    """
    global _patience
    previous, _patience = _patience, seconds
    try:
        yield
    finally:
        _patience = previous


def _acquire(handle, wait_seconds, message, step=0.25, admit=None):
    """Poll for the lock; short turns between threads keep the first waits short too.

    admit, when given, is asked once the lock is held; False releases it and polls on.
    """
    import fcntl

    deadline, delay = time.monotonic() + wait_seconds, 0.01
    while True:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if admit is None or admit():
                return
            fcntl.flock(handle, fcntl.LOCK_UN)
        except BlockingIOError:
            pass
        if time.monotonic() >= deadline:
            raise VeriFlowError(message)
        time.sleep(delay)
        delay = min(delay * 2, step)


def _paused_elsewhere(root: Path) -> bool:
    """True while another live process has paused its worker lock; see WorkerLock.paused.

    The OS frees the marker if that process dies, so a crash never leaves the state blocked.
    """
    import fcntl

    path = root / "worker-pause.lock"
    if not path.exists():
        return False
    with path.open("a+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.seek(0)
            return handle.read().strip() != str(os.getpid())
        fcntl.flock(handle, fcntl.LOCK_UN)
        return False


class WorkerLock:
    """The held worker lock; paused() lets this process's other threads in during a long,
    self-checked step."""

    def __init__(self, handle, root):
        self.handle, self.root, self.held = handle, root, True

    @contextmanager
    def paused(self, wait_back: float = 3600):
        """Release the lock to this process only; another process still finds it busy.

        If the lock cannot be taken back, held stays False and the caller must not write.
        """
        import fcntl

        with (self.root / "worker-pause.lock").open("a+") as marker:
            # Taken before the worker lock is released, so no other process slips in between.
            _acquire(marker, wait_back, WORKER_BUSY)
            marker.seek(0)
            marker.truncate()
            marker.write(str(os.getpid()))
            marker.flush()
            self.held = False
            fcntl.flock(self.handle, fcntl.LOCK_UN)
            try:
                yield
            finally:
                try:
                    # Take the lock back before any state is written again.
                    _acquire(self.handle, max(wait_back, _patience), WORKER_BUSY)
                    self.held = True
                finally:
                    fcntl.flock(marker, fcntl.LOCK_UN)


@contextmanager
def exclusive_worker(root: Path, wait_seconds: float | None = None):
    """One local worker; the OS releases ownership if the process dies.

    With wait_seconds (or inside patient_workers), wait that long for another worker instead of
    failing at once. This is deliberately not a distributed lease or the production scheduler.
    """
    import fcntl

    wait = _patience if wait_seconds is None else wait_seconds
    with (root / "worker.lock").open("a") as handle:
        _acquire(handle, wait, WORKER_BUSY, admit=lambda: not _paused_elsewhere(root))
        lock = WorkerLock(handle, root)
        try:
            yield lock
        finally:
            if lock.held:
                fcntl.flock(handle, fcntl.LOCK_UN)


@contextmanager
def calls_in_flight(root: Path, wait_seconds: float = 0):
    """Held while provider calls run outside exclusive_worker, so no sweep marks them unknown.

    A sweep's probe holds the lock for an instant; wait_seconds rides over that.
    """
    import fcntl

    with (root / "inflight.lock").open("a") as handle:
        _acquire(handle, wait_seconds, "Another process already has provider calls in flight", 0.1)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def calls_may_be_in_flight(root: Path) -> bool:
    """True while a live process holds calls_in_flight; the OS frees it if that process dies."""
    import fcntl

    path = root / "inflight.lock"
    if not path.exists():
        return False
    with path.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(handle, fcntl.LOCK_UN)
        return False
