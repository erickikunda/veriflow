"""The single fleet transition layer: claims, leases, completion, controls and reconciliation.

Lock order for every transition: pool claim locks (advisory, sorted), tenant claim lock
(advisory, try only), scan row, job row, attempt row. Claims and the reconciler take row locks
with SKIP LOCKED and never wait; heartbeats lock only their attempt row. Lease decisions use
database clock_timestamp() read after the locks are held, never a transaction start time.
"""

import hashlib
import json
import math
import uuid
from datetime import timedelta

from pydantic import TypeAdapter
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from veriflow.domain import VeriFlowError
from veriflow.fleet.contracts import (
    RETRYABLE_FAILURES,
    FailureCategory,
    ProgressUpdate,
    ResultManifest,
    digest,
)
from veriflow.fleet.persistence import safe
from veriflow.fleet.policies import PolicySettings, selected_profiles
from veriflow.fleet.schemas import (
    ARCHIVE_TYPES,
    ClaimInput,
    ClaimResponse,
    CompleteResponse,
    ContractRejected,
    HeartbeatResponse,
    ProgressResult,
)

ACTIVE_JOB_STATES = ("blocked", "queued", "running", "retry_wait")
RESUMABLE_JOB_STATES = ("failed", "dead", "cancelled")
RECEIPT_DAYS = 30
# Counter-only progress is written at most once per attempt in this many seconds.
COALESCE_SECONDS = 5
INPUTS = TypeAdapter(ClaimInput)


def rejected(code, status, message):
    return ContractRejected(code, status, message)


def lost_authority():
    return rejected("lost_authority", 409, "The attempt no longer holds this job")


def log_path(number):
    """The attempt-relative path of log chunk number (1-based)."""
    return f"logs/chunk-{int(number):06d}.ndjson"


def new_id(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:24]}"


def jsonb(value):
    return json.dumps(value, sort_keys=True, default=str)


class DatabaseClock:
    """Database time, read after locks are held. Tests move offset_seconds; they never sleep."""

    def __init__(self):
        self.offset_seconds = 0.0

    def now(self, connection):
        return connection.execute(
            text("SELECT clock_timestamp() + make_interval(secs => :offset)"),
            {"offset": self.offset_seconds},
        ).scalar()


def event(connection, tenant_id, aggregate, aggregate_id, actor, transition, reason=None):
    """Append an event in the caller's transaction; the caller holds the aggregate's row lock."""
    sequence = connection.execute(
        text(
            "SELECT coalesce(max(sequence), 0) + 1 FROM fleet.events "
            "WHERE aggregate = :aggregate AND aggregate_id = :id"
        ),
        {"aggregate": aggregate, "id": aggregate_id},
    ).scalar()
    connection.execute(
        text(
            "INSERT INTO fleet.events (event_id, tenant_id, aggregate, aggregate_id, sequence, "
            "actor, transition, reason_code) VALUES (:event_id, :tenant, :aggregate, :id, "
            ":sequence, :actor, :transition, :reason)"
        ),
        {
            "event_id": new_id("ev"),
            "tenant": tenant_id,
            "aggregate": aggregate,
            "id": aggregate_id,
            "sequence": sequence,
            "actor": actor,
            "transition": transition,
            "reason": reason,
        },
    )


def lock_scan(connection, scan_id, skip=False):
    return connection.execute(
        text(
            "SELECT * FROM fleet.scans WHERE scan_id = :id FOR UPDATE"
            + (" SKIP LOCKED" if skip else "")
        ),
        {"id": scan_id},
    ).first()


def lock_job(connection, job_id, skip=False):
    return connection.execute(
        text(
            "SELECT * FROM fleet.jobs WHERE job_id = :id FOR UPDATE"
            + (" SKIP LOCKED" if skip else "")
        ),
        {"id": job_id},
    ).first()


def lock_attempt(connection, attempt_id, skip=False):
    return connection.execute(
        text(
            "SELECT * FROM fleet.attempts WHERE attempt_id = :id FOR UPDATE"
            + (" SKIP LOCKED" if skip else "")
        ),
        {"id": attempt_id},
    ).first()


def holds(attempt, authority, now):
    """Owner, generation, epoch and a live lease; an expired owner cannot renew itself."""
    return (
        attempt is not None
        and attempt.job_id == authority.job_id
        and attempt.owner == authority.owner
        and attempt.generation == authority.generation
        and attempt.execution_epoch == authority.execution_epoch
        and attempt.finished_at is None
        and attempt.lease_expires_at > now
    )


CANDIDATES = text(
    """
    WITH running AS (
        SELECT tenant_id, resource_class, count(*) AS n
        FROM fleet.jobs WHERE state = 'running' GROUP BY tenant_id, resource_class
    ),
    tenant_running AS (SELECT tenant_id, sum(n) AS n FROM running GROUP BY tenant_id),
    pool_running AS (SELECT resource_class, sum(n) AS n FROM running GROUP BY resource_class)
    SELECT j.job_id, j.scan_id, j.tenant_id
    FROM fleet.jobs j
    JOIN fleet.scans s ON s.scan_id = j.scan_id
    LEFT JOIN tenant_running t ON t.tenant_id = j.tenant_id
    LEFT JOIN pool_running p ON p.resource_class = j.resource_class
    LEFT JOIN fleet.dispatch_controls d ON d.control_key = 'tenant:' || j.tenant_id
    WHERE j.state IN ('queued', 'retry_wait')
      AND j.eligible_at <= :now
      AND j.resource_class = ANY(:classes)
      AND j.required_capabilities <@ CAST(:capabilities AS jsonb)
      AND s.desired_state = 'active'
      AND j.execution_epoch = s.execution_epoch
      AND coalesce(d.mode, 'normal') = 'normal'
      AND coalesce(t.n, 0) < :tenant_cap
      AND coalesce(p.n, 0) < :pool_cap
    ORDER BY
      coalesce(t.n, 0),
      j.priority + least(100, floor(extract(epoch FROM (:now - j.eligible_at)) / :aging)) DESC,
      j.eligible_at,
      j.job_id
    LIMIT :limit
    """
)


class QueueService:
    """Every caller uses these methods; HTTP handlers and workers own no transitions."""

    def __init__(self, bind, settings, clock=None, artifact_root=""):
        self.bind, self.settings = bind, settings
        self.clock = clock or DatabaseClock()
        self.artifact_root = artifact_root

    def _run(self, operation, message):
        return safe(operation, message)

    # Creation

    def create_scan(
        self,
        tenant_id,
        submission_id,
        row_number,
        repository_id,
        policy_id,
        policy_version,
        policy_digest,
        effective_policy,
        input_document,
        actor,
        priority=50,
        required_capabilities=(),
    ):
        """One scan and its first job, pinned to the frozen policy settings."""
        settings = PolicySettings.model_validate(effective_policy, strict=False)
        stage_input = INPUTS.validate_python(input_document)
        stage = "acquire" if stage_input.kind == "acquisition" else "repository_scan"
        identity = None if stage == "acquire" else stage_input.identity.model_dump(mode="json")
        scan_id, job_id = new_id("scan"), new_id("job")

        def run():
            with self.bind.begin() as connection:
                now = self.clock.now(connection)
                connection.execute(
                    text(
                        "INSERT INTO fleet.scans (scan_id, tenant_id, submission_id, row_number, "
                        "repository_id, policy_id, policy_version, policy_digest, "
                        "effective_policy, input_identity, expected_profiles, desired_state, "
                        "created_at, updated_at) VALUES (:scan, :tenant, :submission, :row, "
                        ":repository, :policy, :version, :digest, CAST(:settings AS jsonb), "
                        "CAST(:identity AS jsonb), CAST(:expected AS jsonb), 'active', :now, :now)"
                    ),
                    {
                        "scan": scan_id,
                        "tenant": tenant_id,
                        "submission": submission_id,
                        "row": row_number,
                        "repository": repository_id,
                        "policy": policy_id,
                        "version": policy_version,
                        "digest": policy_digest,
                        "settings": jsonb(settings.model_dump(mode="json")),
                        "identity": None if identity is None else jsonb(identity),
                        "expected": None
                        if stage == "acquire"
                        else jsonb(self.expected_profiles(settings)),
                        "now": now,
                    },
                )
                event(connection, tenant_id, "scan", scan_id, actor, "created")
                self._insert_job(
                    connection,
                    job_id,
                    tenant_id,
                    scan_id,
                    stage,
                    1,
                    stage_input.model_dump(mode="json"),
                    settings,
                    priority,
                    list(required_capabilities),
                    settings.retry_ceiling,
                    now,
                    actor,
                )
            return scan_id, job_id

        return self._run(run, "Scan creation failed")

    @staticmethod
    def expected_profiles(settings):
        """The pinned required profile set of a policy, before any scan runs."""
        settings = PolicySettings.model_validate(settings, strict=False)
        return [item["profile_id"] for item in selected_profiles(settings)]

    def _insert_job(
        self,
        connection,
        job_id,
        tenant_id,
        scan_id,
        stage,
        epoch,
        input_document,
        settings,
        priority,
        capabilities,
        retry_limit,
        now,
        actor,
    ):
        """Insert a job unless its (scan, logical key, epoch) exists; returns whether it did."""
        created = connection.execute(
            text(
                "INSERT INTO fleet.jobs (job_id, tenant_id, scan_id, stage, logical_key, state, "
                "priority, eligible_at, resource_class, required_capabilities, input, "
                "retry_limit, execution_epoch, created_at, updated_at) VALUES (:job, :tenant, "
                ":scan, :stage, :stage, 'queued', :priority, :now, :resource, "
                "CAST(:capabilities AS jsonb), CAST(:input AS jsonb), :retry_limit, :epoch, "
                ":now, :now) ON CONFLICT ON CONSTRAINT uq_jobs_logical DO NOTHING"
            ),
            {
                "job": job_id,
                "tenant": tenant_id,
                "scan": scan_id,
                "stage": stage,
                "priority": priority,
                "now": now,
                "resource": settings["resource_class"]
                if isinstance(settings, dict)
                else settings.resource_class,
                "capabilities": jsonb(capabilities),
                "input": jsonb(input_document),
                "retry_limit": retry_limit,
                "epoch": epoch,
            },
        ).rowcount
        if created:
            event(connection, tenant_id, "job", job_id, actor, "queued")
        return bool(created)

    # Claims and leases

    def claim(self, owner, capabilities, resource_classes):
        """A ClaimResponse for the fairest eligible job, or None when no work is eligible."""
        classes = sorted(set(resource_classes))
        capabilities = sorted(set(capabilities))
        if not classes:
            return None

        def run():
            with self.bind.begin() as connection:
                # Serialize claims per pool so the pool cap holds; sorted order avoids deadlock.
                for pool in classes:
                    connection.execute(
                        text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
                        {"key": f"veriflow-claim-pool:{pool}"},
                    )
                if self._dispatch_mode(connection, "fleet") != "normal":
                    return None
                now = self.clock.now(connection)
                candidates = connection.execute(
                    CANDIDATES,
                    {
                        "now": now,
                        "classes": classes,
                        "capabilities": jsonb(capabilities),
                        "tenant_cap": self.settings.max_active_per_tenant,
                        "pool_cap": self.settings.max_active_per_pool,
                        "aging": self.settings.aging_seconds,
                        "limit": self.settings.claim_candidates,
                    },
                ).all()
                for candidate in candidates:
                    claimed = self._take(connection, candidate, owner)
                    if claimed is not None:
                        return claimed
                return None

        return self._run(run, "Claim failed")

    def _take(self, connection, candidate, owner):
        # Try-only: a claimer never waits on a tenant, so tenant locks cannot deadlock.
        if not connection.execute(
            text("SELECT pg_try_advisory_xact_lock(hashtext(:key))"),
            {"key": f"veriflow-claim-tenant:{candidate.tenant_id}"},
        ).scalar():
            return None
        scan = lock_scan(connection, candidate.scan_id, skip=True)
        job = scan and lock_job(connection, candidate.job_id, skip=True)
        if job is None:
            return None
        now = self.clock.now(connection)
        running = connection.execute(
            text("SELECT count(*) FROM fleet.jobs WHERE tenant_id = :t AND state = 'running'"),
            {"t": job.tenant_id},
        ).scalar()
        if (
            job.state not in ("queued", "retry_wait")
            or job.eligible_at > now
            or scan.desired_state != "active"
            or job.execution_epoch != scan.execution_epoch
            or running >= self.settings.max_active_per_tenant
            or self._dispatch_mode(connection, f"tenant:{job.tenant_id}") != "normal"
        ):
            return None
        generation = connection.execute(
            text("SELECT coalesce(max(generation), 0) + 1 FROM fleet.attempts WHERE job_id = :j"),
            {"j": job.job_id},
        ).scalar()
        attempt_id = new_id("att")
        lease = now + timedelta(seconds=self.settings.lease_seconds)
        connection.execute(
            text(
                "INSERT INTO fleet.attempts (attempt_id, tenant_id, job_id, attempt_number, "
                "owner, generation, execution_epoch, lease_expires_at, started_at) VALUES "
                "(:a, :t, :j, :n, :owner, :g, :e, :lease, :now)"
            ),
            {
                "a": attempt_id,
                "t": job.tenant_id,
                "j": job.job_id,
                "n": job.attempts_used + 1,
                "owner": owner,
                "g": generation,
                "e": job.execution_epoch,
                "lease": lease,
                "now": now,
            },
        )
        connection.execute(
            text(
                "UPDATE fleet.jobs SET state = 'running', attempts_used = attempts_used + 1, "
                "updated_at = :now WHERE job_id = :j"
            ),
            {"now": now, "j": job.job_id},
        )
        event(connection, job.tenant_id, "job", job.job_id, owner, "claimed")
        return ClaimResponse.model_validate(
            {
                "job": {
                    "job_id": job.job_id,
                    "tenant_id": job.tenant_id,
                    "scan_id": job.scan_id,
                    "stage": job.stage,
                    "logical_key": job.logical_key,
                    "state": "running",
                    "priority": job.priority,
                    "eligible_at": job.eligible_at,
                    "resource_class": job.resource_class,
                    "required_capabilities": job.required_capabilities,
                    "retry_limit": job.retry_limit,
                    "attempts_used": job.attempts_used + 1,
                    "execution_epoch": job.execution_epoch,
                },
                "attempt": {
                    "attempt_id": attempt_id,
                    "job_id": job.job_id,
                    "attempt_number": job.attempts_used + 1,
                    "owner": owner,
                    "generation": generation,
                    "execution_epoch": job.execution_epoch,
                    "lease_expires_at": lease,
                    "started_at": now,
                },
                "policy_settings": scan.effective_policy,
                "policy_digest": scan.policy_digest,
                "input": job.input,
            },
            strict=False,
        )

    def heartbeat(self, authority):
        """Renew a live lease; reports a cancel request so the worker stops its children."""

        def run():
            with self.bind.begin() as connection:
                attempt = lock_attempt(connection, authority.attempt_id)
                now = self.clock.now(connection)
                if not holds(attempt, authority, now):
                    raise lost_authority()
                state = connection.execute(
                    text(
                        "SELECT j.state, j.execution_epoch AS job_epoch, s.desired_state, "
                        "s.execution_epoch AS scan_epoch FROM fleet.jobs j JOIN fleet.scans s "
                        "ON s.scan_id = j.scan_id WHERE j.job_id = :j"
                    ),
                    {"j": attempt.job_id},
                ).one()
                lease = now + timedelta(seconds=self.settings.lease_seconds)
                connection.execute(
                    text(
                        "UPDATE fleet.attempts SET lease_expires_at = :lease, "
                        "last_heartbeat_at = :now WHERE attempt_id = :a"
                    ),
                    {"lease": lease, "now": now, "a": attempt.attempt_id},
                )
                cancel = (
                    state.state == "cancelled"
                    or state.desired_state == "cancelled"
                    or state.job_epoch != attempt.execution_epoch
                    or state.scan_epoch != attempt.execution_epoch
                )
                return HeartbeatResponse(lease_expires_at=lease, cancel_requested=cancel)

        return self._run(run, "Heartbeat failed")

    def _locked_authority(self, connection, authority):
        """scan, job and attempt locked in order, after the attempt is proven live."""
        scan_id = connection.execute(
            text("SELECT scan_id FROM fleet.jobs WHERE job_id = :j"), {"j": authority.job_id}
        ).scalar()
        if scan_id is None:
            raise lost_authority()
        scan = lock_scan(connection, scan_id)
        job = lock_job(connection, authority.job_id)
        attempt = lock_attempt(connection, authority.attempt_id)
        return scan, job, attempt, self.clock.now(connection)

    # Progress and logs

    def progress(self, authority, updates):
        """Apply worker progress for the live attempt; the projection never moves backwards.

        A higher sequence is applied; the same sequence with the same content is a duplicate;
        anything else is rejected. A phase or profile change is a milestone and is written at
        once; a counter-only change is written at most once per COALESCE_SECONDS. Server time
        decides freshness, so worker clock skew cannot make progress look newer.
        """
        updates = [
            item
            if isinstance(item, ProgressUpdate)
            else ProgressUpdate.model_validate(item, strict=False)
            for item in updates
        ]
        counts = {"accepted": 0, "duplicates": 0, "rejected": 0}

        def run():
            with self.bind.begin() as connection:
                attempt = lock_attempt(connection, authority.attempt_id)
                now = self.clock.now(connection)
                if not holds(attempt, authority, now):
                    raise lost_authority()
                scan_id = connection.execute(
                    text("SELECT scan_id FROM fleet.jobs WHERE job_id = :j"),
                    {"j": attempt.job_id},
                ).scalar()
                snapshot = connection.execute(
                    text("SELECT * FROM fleet.progress_snapshots WHERE attempt_id = :a FOR UPDATE"),
                    {"a": attempt.attempt_id},
                ).first()
                for update in sorted(updates, key=lambda item: item.sequence):
                    if (
                        update.attempt_id,
                        update.job_id,
                        update.scan_id,
                        update.generation,
                        update.execution_epoch,
                    ) != (
                        attempt.attempt_id,
                        attempt.job_id,
                        scan_id,
                        attempt.generation,
                        attempt.execution_epoch,
                    ):
                        counts["rejected"] += 1
                        continue
                    found = digest(update.model_dump(mode="json"))
                    last = snapshot.last_sequence if snapshot is not None else 0
                    if update.sequence < last:
                        counts["rejected"] += 1
                        continue
                    if update.sequence == last:
                        counts["duplicates" if found == snapshot.last_digest else "rejected"] += 1
                        continue
                    counts["accepted"] += 1
                    shape = (update.phase.value, update.state, update.language, update.profile)
                    milestone = snapshot is None or shape != (
                        snapshot.phase,
                        snapshot.state,
                        snapshot.language,
                        snapshot.profile,
                    )
                    if milestone:
                        self._milestone(connection, attempt, scan_id, update, now)
                    elif snapshot.received_at > now - timedelta(seconds=COALESCE_SECONDS):
                        continue
                    snapshot = self._snapshot(connection, attempt, scan_id, update, found, now)
                return ProgressResult(**counts)

        return self._run(run, "Progress update failed")

    def _milestone(self, connection, attempt, scan_id, update, now):
        connection.execute(
            text(
                "INSERT INTO fleet.attempt_milestones (attempt_id, sequence, tenant_id, scan_id, "
                "generation, phase, state, language, profile, total_units, unit, reason_code, "
                "observed_at, received_at) VALUES (:a, :q, :t, :s, :g, :phase, :state, :lang, "
                ":profile, :total, :unit, :reason, :observed, :now)"
            ),
            {
                "a": attempt.attempt_id,
                "q": update.sequence,
                "t": attempt.tenant_id,
                "s": scan_id,
                "g": attempt.generation,
                "phase": update.phase.value,
                "state": update.state,
                "lang": update.language,
                "profile": update.profile,
                "total": update.total_units,
                "unit": update.unit,
                "reason": update.reason_code,
                "observed": update.observed_at,
                "now": now,
            },
        )

    def _snapshot(self, connection, attempt, scan_id, update, found, now):
        return connection.execute(
            text(
                "INSERT INTO fleet.progress_snapshots (attempt_id, tenant_id, scan_id, "
                "generation, last_sequence, last_digest, phase, state, language, profile, "
                "completed_units, total_units, unit, reason_code, received_at, observed_at, "
                "last_progress_at) VALUES (:a, :t, :s, :g, :q, :d, :phase, :state, :lang, "
                ":profile, :done, :total, :unit, :reason, :now, :observed, :now) "
                "ON CONFLICT (attempt_id) DO UPDATE SET last_sequence = EXCLUDED.last_sequence, "
                "last_digest = EXCLUDED.last_digest, phase = EXCLUDED.phase, "
                "state = EXCLUDED.state, language = EXCLUDED.language, "
                "profile = EXCLUDED.profile, completed_units = EXCLUDED.completed_units, "
                "total_units = EXCLUDED.total_units, unit = EXCLUDED.unit, "
                "reason_code = EXCLUDED.reason_code, received_at = EXCLUDED.received_at, "
                "observed_at = EXCLUDED.observed_at, last_progress_at = EXCLUDED.last_progress_at "
                "RETURNING *"
            ),
            {
                "a": attempt.attempt_id,
                "t": attempt.tenant_id,
                "s": scan_id,
                "g": attempt.generation,
                "q": update.sequence,
                "d": found,
                "phase": update.phase.value,
                "state": update.state,
                "lang": update.language,
                "profile": update.profile,
                "done": update.completed_units,
                "total": update.total_units,
                "unit": update.unit,
                "reason": update.reason_code,
                "observed": update.observed_at,
                "now": now,
            },
        ).first()

    def log_chunk(self, authority, number, first_cursor, last_cursor, entries, staged):
        """Register one verified log chunk object of the live attempt; a retry is a no-op."""
        from veriflow.fleet.artifacts import attempt_key

        def run():
            with self.bind.begin() as connection:
                attempt = lock_attempt(connection, authority.attempt_id)
                now = self.clock.now(connection)
                if not holds(attempt, authority, now):
                    raise lost_authority()
                scan_id = connection.execute(
                    text("SELECT scan_id FROM fleet.jobs WHERE job_id = :j"),
                    {"j": attempt.job_id},
                ).scalar()
                expected = attempt_key(
                    self.artifact_root,
                    attempt.tenant_id,
                    scan_id,
                    attempt.job_id,
                    attempt.attempt_id,
                    attempt.generation,
                    log_path(number),
                )
                if staged.object_key != expected:
                    raise rejected("artifact_invalid", 422, "Log chunk is not this attempt's")
                existing = connection.execute(
                    text(
                        "SELECT sha256 FROM fleet.log_chunks WHERE attempt_id = :a "
                        "AND chunk_number = :n"
                    ),
                    {"a": attempt.attempt_id, "n": number},
                ).first()
                if existing is not None:
                    if existing.sha256 != staged.sha256:
                        raise rejected("log_chunk_conflict", 409, "Log chunk already differs")
                    return False
                connection.execute(
                    text(
                        "INSERT INTO fleet.log_chunks (attempt_id, chunk_number, tenant_id, "
                        "first_cursor, last_cursor, entries, byte_length, object_key, sha256, "
                        "created_at) VALUES (:a, :n, :t, :f, :l, :e, :b, :k, :d, :now)"
                    ),
                    {
                        "a": attempt.attempt_id,
                        "n": number,
                        "t": attempt.tenant_id,
                        "f": first_cursor,
                        "l": last_cursor,
                        "e": entries,
                        "b": staged.length,
                        "k": staged.object_key,
                        "d": staged.sha256,
                        "now": now,
                    },
                )
                return True

        return self._run(run, "Log chunk registration failed")

    # Completion

    def complete(self, authority, manifest, artifacts):
        """Publish one result per job and epoch; a retried identical request returns it again.

        artifacts are the objects the publisher verified outside this transaction, one for
        each manifest file. Their keys must be this attempt's own keys; nothing else is trusted.
        """
        manifest = (
            manifest
            if isinstance(manifest, ResultManifest)
            else ResultManifest.model_validate(manifest, strict=False)
        )
        manifest_digest = manifest.manifest_digest

        def run():
            with self.bind.begin() as connection:
                scan, job, attempt, now = self._locked_authority(connection, authority)
                accepted = connection.execute(
                    text(
                        "SELECT result_id, attempt_id, manifest_digest FROM fleet.results "
                        "WHERE job_id = :j AND execution_epoch = :e"
                    ),
                    {"j": authority.job_id, "e": authority.execution_epoch},
                ).first()
                if accepted is not None:
                    if (
                        accepted.attempt_id == authority.attempt_id
                        and accepted.manifest_digest == manifest_digest
                    ):
                        return CompleteResponse(
                            result_id=accepted.result_id,
                            manifest_digest=manifest_digest,
                            already_accepted=True,
                        )
                    raise rejected(
                        "result_already_accepted", 409, "Another result is already accepted"
                    )
                if (
                    not holds(attempt, authority, now)
                    or job.state != "running"
                    or job.execution_epoch != authority.execution_epoch
                    or scan.execution_epoch != authority.execution_epoch
                    or scan.desired_state == "cancelled"
                ):
                    raise lost_authority()
                self._check_manifest(scan, job, attempt, manifest)
                objects = self._check_objects(scan, job, attempt, manifest, artifacts)
                result_id = new_id("res")
                connection.execute(
                    text(
                        "INSERT INTO fleet.results (result_id, tenant_id, job_id, "
                        "execution_epoch, attempt_id, manifest_digest, manifest, provenance, "
                        "published_at) VALUES (:r, :t, :j, :e, :a, :d, CAST(:m AS jsonb), "
                        "CAST(:p AS jsonb), :now)"
                    ),
                    {
                        "r": result_id,
                        "t": job.tenant_id,
                        "j": job.job_id,
                        "e": job.execution_epoch,
                        "a": attempt.attempt_id,
                        "d": manifest_digest,
                        "m": jsonb(manifest.model_dump(mode="json")),
                        "p": jsonb({"owner": attempt.owner, "generation": attempt.generation}),
                        "now": now,
                    },
                )
                for item in manifest.coverage:
                    connection.execute(
                        text(
                            "INSERT INTO fleet.coverage (result_id, profile_id, tenant_id, "
                            "outcome, reason_code) VALUES (:r, :p, :t, :o, :c)"
                        ),
                        {
                            "r": result_id,
                            "p": item.profile_id,
                            "t": job.tenant_id,
                            "o": item.outcome.value,
                            "c": item.reason_code,
                        },
                    )
                self._publish_objects(connection, scan, job, attempt, result_id, manifest, objects)
                self._project(connection, scan, job, result_id, manifest, now)
                connection.execute(
                    text("UPDATE fleet.attempts SET finished_at = :now WHERE attempt_id = :a"),
                    {"now": now, "a": attempt.attempt_id},
                )
                connection.execute(
                    text(
                        "UPDATE fleet.jobs SET state = 'succeeded', updated_at = :now "
                        "WHERE job_id = :j"
                    ),
                    {"now": now, "j": job.job_id},
                )
                event(connection, job.tenant_id, "job", job.job_id, attempt.owner, "succeeded")
                if job.stage == "acquire":
                    self._after_acquire(connection, scan, job, result_id, manifest, now)
                return CompleteResponse(
                    result_id=result_id, manifest_digest=manifest_digest, already_accepted=False
                )

        return self._run(run, "Completion failed")

    def may_publish(self, authority):
        """A read-only check before object verification: a live lease or this attempt's result.

        It saves a stale worker's object reads; complete() decides again under row locks.
        """

        def run():
            with self.bind.connect() as connection:
                attempt = connection.execute(
                    text("SELECT * FROM fleet.attempts WHERE attempt_id = :a"),
                    {"a": authority.attempt_id},
                ).first()
                accepted = connection.execute(
                    text(
                        "SELECT 1 FROM fleet.results WHERE job_id = :j AND execution_epoch = :e "
                        "AND attempt_id = :a"
                    ),
                    {
                        "j": authority.job_id,
                        "e": authority.execution_epoch,
                        "a": authority.attempt_id,
                    },
                ).first()
                return accepted is not None or holds(attempt, authority, self.clock.now(connection))

        return self._run(run, "Publication check failed")

    def _check_manifest(self, scan, job, attempt, manifest):
        """The manifest must describe this assignment; worker-supplied scope is never trusted."""
        expected = (
            scan.tenant_id,
            scan.scan_id,
            job.job_id,
            attempt.attempt_id,
            attempt.generation,
            attempt.execution_epoch,
            scan.policy_digest,
        )
        found = (
            manifest.tenant_id,
            manifest.scan_id,
            manifest.job_id,
            manifest.attempt_id,
            manifest.generation,
            manifest.execution_epoch,
            manifest.policy_digest,
        )
        if expected != found:
            raise rejected("manifest_mismatch", 422, "Manifest does not match the assignment")
        if scan.expected_profiles is not None and set(scan.expected_profiles) != set(
            manifest.expected_profiles
        ):
            raise rejected(
                "manifest_mismatch", 422, "Manifest expected profiles differ from the pinned set"
            )
        if scan.input_identity is not None and manifest.input.model_dump(
            mode="json", exclude_none=True
        ) != {k: v for k, v in scan.input_identity.items() if v is not None}:
            raise rejected("manifest_mismatch", 422, "Manifest input differs from the scan input")

    def _check_objects(self, scan, job, attempt, manifest, artifacts):
        """One verified object for each manifest file, at this attempt's own key."""
        from veriflow.fleet.artifacts import attempt_key

        by_path = {}
        for item in artifacts or ():
            if item.path in by_path:
                raise rejected("artifact_invalid", 422, "An artifact is listed twice")
            by_path[item.path] = item
        if set(by_path) != {f.path for f in manifest.files}:
            raise rejected("artifact_missing", 422, "Every manifest file needs a verified object")
        for item in manifest.files:
            found = by_path[item.path]
            expected = attempt_key(
                self.artifact_root,
                scan.tenant_id,
                scan.scan_id,
                job.job_id,
                attempt.attempt_id,
                attempt.generation,
                item.path,
            )
            if (found.object_key, found.sha256, found.length) != (
                expected,
                item.sha256,
                item.length,
            ):
                raise rejected(
                    "artifact_invalid", 422, "A verified object does not match its manifest file"
                )
        return by_path

    def _publish_objects(self, connection, scan, job, attempt, result_id, manifest, objects):
        from veriflow.fleet.artifacts import artifact_id

        for item in manifest.files:
            connection.execute(
                text(
                    "INSERT INTO fleet.artifacts (artifact_id, tenant_id, scan_id, job_id, "
                    "attempt_id, result_id, path, object_key, object_version, sha256, length, "
                    "media_type, access) VALUES (:id, :t, :s, :j, :a, :r, :p, :k, :v, :d, :n, "
                    ":m, :x)"
                ),
                {
                    "id": artifact_id(result_id, item.path),
                    "t": scan.tenant_id,
                    "s": scan.scan_id,
                    "j": job.job_id,
                    "a": attempt.attempt_id,
                    "r": result_id,
                    "p": item.path,
                    "k": objects[item.path].object_key,
                    "v": objects[item.path].version,
                    "d": item.sha256,
                    "n": item.length,
                    "m": item.media_type,
                    "x": item.access,
                },
            )

    def _project(self, connection, scan, job, result_id, manifest, now):
        """The report and coverage summary that list views read, in the same transaction."""
        coverage = {outcome: 0 for outcome in ("completed", "failed", "skipped", "unsupported")}
        for item in manifest.coverage:
            coverage[item.outcome.value] += 1
        files = {access: 0 for access in ("report", "source", "log")}
        for item in manifest.files:
            files[item.access] += 1
        connection.execute(
            text(
                "INSERT INTO fleet.result_projections (result_id, tenant_id, scan_id, job_id, "
                "stage, expected_profiles, coverage, files, total_bytes, published_at) VALUES "
                "(:r, :t, :s, :j, :stage, :e, CAST(:c AS jsonb), CAST(:f AS jsonb), :b, :now)"
            ),
            {
                "r": result_id,
                "t": scan.tenant_id,
                "s": scan.scan_id,
                "j": job.job_id,
                "stage": job.stage,
                "e": len(manifest.expected_profiles),
                "c": jsonb(coverage),
                "f": jsonb(files),
                "b": sum(item.length for item in manifest.files),
                "now": now,
            },
        )

    def _after_acquire(self, connection, scan, job, result_id, manifest, now):
        """Pin the captured input and create the scan job in the same transaction."""
        archives = [
            f for f in manifest.files if f.access == "source" and f.media_type in ARCHIVE_TYPES
        ]
        receipts = [f for f in manifest.files if f.path == "receipt.json"]
        if len(archives) != 1 or len(receipts) != 1:
            raise rejected(
                "manifest_mismatch", 422, "Acquisition needs one source archive and receipt.json"
            )

        from veriflow.fleet.artifacts import artifact_id

        def reference(item):
            # The verified object registered in this transaction under the same ID.
            return {
                "artifact_id": artifact_id(result_id, item.path),
                "sha256": item.sha256,
                "length": item.length,
                "media_type": item.media_type,
            }

        identity = manifest.input.model_dump(mode="json")
        scan_input = INPUTS.validate_python(
            {
                "kind": "scan",
                "identity": identity,
                "archive": reference(archives[0]),
                "receipt": reference(receipts[0]),
            }
        )
        # The required profile set is pinned before the scan job exists.
        connection.execute(
            text(
                "UPDATE fleet.scans SET input_identity = CAST(:i AS jsonb), "
                "expected_profiles = CAST(:e AS jsonb), updated_at = :now WHERE scan_id = :s"
            ),
            {
                "i": jsonb(identity),
                "e": jsonb(self.expected_profiles(scan.effective_policy)),
                "now": now,
                "s": scan.scan_id,
            },
        )
        event(connection, scan.tenant_id, "scan", scan.scan_id, "service", "input_captured")
        self._insert_job(
            connection,
            new_id("job"),
            scan.tenant_id,
            scan.scan_id,
            "repository_scan",
            job.execution_epoch,
            scan_input.model_dump(mode="json"),
            scan.effective_policy,
            job.priority,
            list(job.required_capabilities),
            scan.effective_policy["retry_ceiling"],
            now,
            "service",
        )

    # Failure and reconciliation

    def fail(self, authority, category, reason_code):
        category = FailureCategory(category)

        def run():
            with self.bind.begin() as connection:
                scan, job, attempt, now = self._locked_authority(connection, authority)
                if not holds(attempt, authority, now):
                    raise lost_authority()
                self._finish_failed(connection, scan, job, attempt, category, reason_code, now)

        self._run(run, "Failure report failed")

    def _finish_failed(self, connection, scan, job, attempt, category, reason_code, now):
        connection.execute(
            text(
                "UPDATE fleet.attempts SET finished_at = :now, failure_category = :c "
                "WHERE attempt_id = :a"
            ),
            {"now": now, "c": category.value, "a": attempt.attempt_id},
        )
        if job.state != "running" or job.execution_epoch != attempt.execution_epoch:
            # Cancelled or superseded: the attempt is closed, the job keeps its state.
            event(
                connection,
                job.tenant_id,
                "job",
                job.job_id,
                attempt.owner,
                "attempt_closed",
                category.value,
            )
            return
        retries_used = job.attempts_used - 1
        if scan.desired_state == "cancelled":
            state, eligible = "cancelled", None
        elif category in RETRYABLE_FAILURES and retries_used < job.retry_limit:
            state, eligible = "retry_wait", now + self.backoff(job.job_id, job.attempts_used)
        elif category in RETRYABLE_FAILURES:
            state, eligible = "dead", None
        else:
            state, eligible = "failed", None
        connection.execute(
            text(
                "UPDATE fleet.jobs SET state = :state, eligible_at = coalesce(:eligible, "
                "eligible_at), updated_at = :now WHERE job_id = :j"
            ),
            {"state": state, "eligible": eligible, "now": now, "j": job.job_id},
        )
        event(
            connection,
            job.tenant_id,
            "job",
            job.job_id,
            attempt.owner,
            state,
            reason_code if category is FailureCategory.INTERNAL else category.value,
        )

    def backoff(self, job_id, attempts_used):
        """Exponential delay with a deterministic ±20% spread, capped by the settings."""
        base = self.settings.backoff_base_seconds * 2 ** max(0, attempts_used - 1)
        spread = int(hashlib.sha256(f"{job_id}:{attempts_used}".encode()).hexdigest()[:8], 16)
        factor = 0.8 + 0.4 * spread / 0xFFFFFFFF
        return timedelta(seconds=min(self.settings.backoff_max_seconds, math.ceil(base * factor)))

    def reconcile(self):
        """Close expired leases in bounded per-item transactions; safe with several replicas."""

        def candidates():
            with self.bind.begin() as connection:
                now = self.clock.now(connection)
                return connection.execute(
                    text(
                        "SELECT a.attempt_id, a.job_id, j.scan_id FROM fleet.attempts a "
                        "JOIN fleet.jobs j ON j.job_id = a.job_id "
                        "WHERE a.finished_at IS NULL AND a.lease_expires_at <= :now "
                        "ORDER BY a.lease_expires_at, a.attempt_id LIMIT :limit"
                    ),
                    {"now": now, "limit": self.settings.reconcile_batch},
                ).all()

        closed = 0
        for item in self._run(candidates, "Reconciliation failed"):
            if self._run(lambda item=item: self._reconcile_one(item), "Reconciliation failed"):
                closed += 1
        return {"expired_leases_closed": closed}

    def _reconcile_one(self, item):
        with self.bind.begin() as connection:
            scan = lock_scan(connection, item.scan_id, skip=True)
            job = scan and lock_job(connection, item.job_id, skip=True)
            attempt = job and lock_attempt(connection, item.attempt_id, skip=True)
            if attempt is None:
                return False
            now = self.clock.now(connection)
            if attempt.finished_at is not None or attempt.lease_expires_at > now:
                return False
            self._finish_failed(
                connection, scan, job, attempt, FailureCategory.LEASE_EXPIRED, None, now
            )
            return True

    # Operator controls

    def allowed_actions(self, tenant_id, scan_id):
        def run():
            with self.bind.connect() as connection:
                scan = self._scan(connection, tenant_id, scan_id)
                return self._allowed(connection, scan)

        return self._run(run, "Action eligibility failed")

    def _scan(self, connection, tenant_id, scan_id, lock=False):
        scan = connection.execute(
            text(
                "SELECT * FROM fleet.scans WHERE scan_id = :s AND tenant_id = :t"
                + (" FOR UPDATE" if lock else "")
            ),
            {"s": scan_id, "t": tenant_id},
        ).first()
        if scan is None:
            # Absent and other-tenant scans look the same.
            raise rejected("not_found", 404, "Scan not found")
        return scan

    def _current_jobs(self, connection, scan):
        return connection.execute(
            text(
                "SELECT * FROM fleet.jobs WHERE scan_id = :s AND execution_epoch = :e "
                "ORDER BY created_at, job_id"
            ),
            {"s": scan.scan_id, "e": scan.execution_epoch},
        ).all()

    def _allowed(self, connection, scan):
        jobs = self._current_jobs(connection, scan)
        states = {job.state for job in jobs}
        unfinished = bool(states & set(ACTIVE_JOB_STATES))
        retryable = bool(states & {"failed", "dead"})
        resumable_epoch = scan.desired_state == "cancelled" or (
            retryable and not unfinished and scan.desired_state == "active"
        )

        def entry(action, allowed, reason):
            return {"action": action, "allowed": allowed, "reason": None if allowed else reason}

        return [
            entry(
                "pause",
                scan.desired_state == "active" and unfinished,
                "Only an active scan with unfinished work can pause",
            ),
            entry("resume", scan.desired_state == "paused" or resumable_epoch, "Nothing to resume"),
            entry(
                "cancel",
                scan.desired_state != "cancelled" and unfinished,
                "No unfinished work to cancel",
            ),
            entry(
                "retry",
                scan.desired_state == "active" and retryable,
                "No failed or dead job in the current epoch",
            ),
        ]

    def act(
        self,
        tenant_id,
        scan_id,
        principal,
        idempotency_key,
        expected_version,
        action,
        reason,
        target_job_ids=(),
        retry_allowance=None,
    ):
        """One audited control action. The receipt lookup comes after the scan lock and before
        the version check, so a lost successful response is recovered and a concurrent duplicate
        returns the first receipt; a changed request under the same key conflicts.
        """
        request = {
            "scan_id": scan_id,
            "action": action,
            "reason": reason,
            "expected_version": expected_version,
            "target_job_ids": sorted(target_job_ids),
            "retry_allowance": retry_allowance,
        }
        request_digest = digest(request)

        def run():
            with self.bind.begin() as connection:
                # Lock first, then look: a concurrent request with this key has either committed
                # its receipt (visible now) or not started its change.
                scan = self._scan(connection, tenant_id, scan_id, lock=True)
                stored = self._receipt(connection, tenant_id, principal, idempotency_key)
                if stored is not None:
                    if stored.request_digest != request_digest:
                        raise rejected(
                            "idempotency_conflict", 409, "Key was used for another request"
                        )
                    return stored.response
                if scan.control_version != expected_version:
                    raise rejected("stale_version", 412, "Scan changed; reload and choose again")
                allowed = {a["action"]: a for a in self._allowed(connection, scan)}
                if action not in allowed:
                    raise rejected("invalid_action", 422, "Unknown action")
                if not allowed[action]["allowed"]:
                    raise rejected("action_not_allowed", 409, allowed[action]["reason"])
                now = self.clock.now(connection)
                response = self._apply(
                    connection, scan, action, principal, target_job_ids, retry_allowance, now
                )
                self._record_action(
                    connection,
                    scan,
                    principal,
                    idempotency_key,
                    request_digest,
                    action,
                    reason,
                    response,
                    now,
                )
                return response

        for _ in range(2):
            try:
                return safe_integrity(run)
            except _Raced:
                # A concurrent request with the same key committed first: return its receipt.
                continue
        raise rejected("idempotency_conflict", 409, "Concurrent requests used one key")

    def _receipt(self, connection, tenant_id, principal, key):
        return connection.execute(
            text(
                "SELECT request_digest, response FROM fleet.mutation_receipts WHERE "
                "tenant_id = :t AND principal = :p AND operation = 'scan_action' AND "
                "idempotency_key = :k"
            ),
            {"t": tenant_id, "p": principal, "k": key},
        ).first()

    def _apply(self, connection, scan, action, actor, target_job_ids, allowance, now):
        jobs = self._current_jobs(connection, scan)
        desired, epoch, affected = scan.desired_state, scan.execution_epoch, []
        if action == "pause":
            desired = "paused"
        elif action == "cancel":
            desired = "cancelled"
            for job in jobs:
                if job.state in ACTIVE_JOB_STATES:
                    locked = lock_job(connection, job.job_id)
                    connection.execute(
                        text(
                            "UPDATE fleet.jobs SET state = 'cancelled', blocked_reason = NULL, "
                            "updated_at = :now WHERE job_id = :j"
                        ),
                        {"now": now, "j": locked.job_id},
                    )
                    event(connection, scan.tenant_id, "job", job.job_id, actor, "cancelled")
                    affected.append(job.job_id)
        elif action == "resume" and scan.desired_state == "paused":
            desired = "active"
        elif action == "resume":
            # A new execution epoch for unfinished work; verified results are kept.
            if allowance is None:
                raise rejected("retry_allowance_required", 422, "Resume needs a retry allowance")
            desired, epoch = "active", scan.execution_epoch + 1
            for job in jobs:
                if job.state in RESUMABLE_JOB_STATES:
                    job_id = new_id("job")
                    self._insert_job(
                        connection,
                        job_id,
                        scan.tenant_id,
                        scan.scan_id,
                        job.stage,
                        epoch,
                        job.input,
                        scan.effective_policy,
                        job.priority,
                        list(job.required_capabilities),
                        allowance,
                        now,
                        actor,
                    )
                    affected.append(job_id)
        elif action == "retry":
            if allowance is None:
                raise rejected("retry_allowance_required", 422, "Retry needs a retry allowance")
            targets = {job.job_id: job for job in jobs if job.state in ("failed", "dead")}
            chosen = list(target_job_ids) or list(targets)
            if not chosen or any(job_id not in targets for job_id in chosen):
                raise rejected("action_not_allowed", 409, "Retry targets failed or dead jobs only")
            for job_id in chosen:
                job = lock_job(connection, job_id)
                limit = job.attempts_used - 1 + allowance
                if limit > 10:
                    raise rejected("retry_budget_exhausted", 409, "Retry ceiling of 10 reached")
                connection.execute(
                    text(
                        "UPDATE fleet.jobs SET state = 'queued', retry_limit = :limit, "
                        "eligible_at = :now, updated_at = :now WHERE job_id = :j"
                    ),
                    {"limit": limit, "now": now, "j": job_id},
                )
                event(connection, scan.tenant_id, "job", job_id, actor, "retried")
                affected.append(job_id)
        version = scan.control_version + 1
        connection.execute(
            text(
                "UPDATE fleet.scans SET desired_state = :d, execution_epoch = :e, "
                "control_version = :v, updated_at = :now WHERE scan_id = :s"
            ),
            {"d": desired, "e": epoch, "v": version, "now": now, "s": scan.scan_id},
        )
        event(connection, scan.tenant_id, "scan", scan.scan_id, actor, action)
        stopping = desired == "cancelled" and bool(
            connection.execute(
                text(
                    "SELECT 1 FROM fleet.attempts a JOIN fleet.jobs j ON j.job_id = a.job_id "
                    "WHERE j.scan_id = :s AND a.finished_at IS NULL LIMIT 1"
                ),
                {"s": scan.scan_id},
            ).first()
        )
        return {
            "action_id": new_id("act"),
            "action": action,
            "control_version": version,
            "execution_epoch": epoch,
            "affected_job_ids": affected,
            "stopping": stopping,
            "desired_state": desired,
        }

    def _record_action(
        self, connection, scan, principal, key, request_digest, action, reason, response, now
    ):
        before = {
            "desired_state": scan.desired_state,
            "version": scan.control_version,
            "epoch": scan.execution_epoch,
        }
        after = {
            "desired_state": response["desired_state"],
            "version": response["control_version"],
            "epoch": response["execution_epoch"],
        }
        connection.execute(
            text(
                "INSERT INTO fleet.configuration_audits (audit_id, tenant_id, scope, actor, "
                "operation, operation_key, target, reason, before_digest, after_digest, "
                "resource_version, succeeded, occurred_at) VALUES (:id, :t, 'tenant', :actor, "
                ":op, :key, :target, :reason, :before, :after, :version, true, :now)"
            ),
            {
                "id": new_id("audit"),
                "t": scan.tenant_id,
                "actor": principal,
                "op": f"scan_{action}",
                "key": f"scan_action:{response['action_id']}",
                "target": scan.scan_id,
                "reason": reason,
                "before": digest(before),
                "after": digest(after),
                "version": response["control_version"],
                "now": now,
            },
        )
        connection.execute(
            text(
                "INSERT INTO fleet.mutation_receipts (receipt_id, tenant_id, principal, "
                "operation, idempotency_key, request_digest, status_code, resource_id, response, "
                "created_at, expires_at) VALUES (:id, :t, :p, 'scan_action', :k, :d, 200, :s, "
                "CAST(:r AS jsonb), :now, :expires)"
            ),
            {
                "id": new_id("rcpt"),
                "t": scan.tenant_id,
                "p": principal,
                "k": key,
                "d": request_digest,
                "s": scan.scan_id,
                "r": jsonb(response),
                "now": now,
                "expires": now + timedelta(days=RECEIPT_DAYS),
            },
        )

    # Dispatch control

    def _dispatch_mode(self, connection, key):
        return (
            connection.execute(
                text("SELECT mode FROM fleet.dispatch_controls WHERE control_key = :k"),
                {"k": key},
            ).scalar()
            or "normal"
        )

    def set_dispatch(self, tenant_id, mode, reason, actor, expected_version):
        """Suspend, drain or restore new claims for the fleet (tenant_id None) or one tenant."""
        key = "fleet" if tenant_id is None else f"tenant:{tenant_id}"

        def run():
            with self.bind.begin() as connection:
                current = connection.execute(
                    text("SELECT * FROM fleet.dispatch_controls WHERE control_key = :k FOR UPDATE"),
                    {"k": key},
                ).first()
                found = None if current is None else current.version
                if found != expected_version:
                    raise rejected("stale_version", 412, "Dispatch control changed")
                version = 1 if current is None else current.version + 1
                now = self.clock.now(connection)
                connection.execute(
                    text(
                        "INSERT INTO fleet.dispatch_controls (control_key, scope, tenant_id, "
                        "mode, version, reason, changed_by, changed_at) VALUES (:k, :scope, :t, "
                        ":mode, :v, :reason, :actor, :now) ON CONFLICT (control_key) DO UPDATE "
                        "SET mode = :mode, version = :v, reason = :reason, changed_by = :actor, "
                        "changed_at = :now"
                    ),
                    {
                        "k": key,
                        "scope": "fleet" if tenant_id is None else "tenant",
                        "t": tenant_id,
                        "mode": mode,
                        "v": version,
                        "reason": reason,
                        "actor": actor,
                        "now": now,
                    },
                )
                connection.execute(
                    text(
                        "INSERT INTO fleet.configuration_audits (audit_id, tenant_id, scope, "
                        "actor, operation, operation_key, target, reason, resource_version, "
                        "succeeded, occurred_at) VALUES (:id, :t, :scope, :actor, 'dispatch', "
                        ":opkey, :k, :reason, :v, true, :now)"
                    ),
                    {
                        "id": new_id("audit"),
                        "t": tenant_id,
                        "scope": "fleet" if tenant_id is None else "tenant",
                        "actor": actor,
                        "opkey": f"dispatch:{key}:{version}",
                        "k": key,
                        "reason": reason,
                        "v": version,
                        "now": now,
                    },
                )
                return {"control_key": key, "mode": mode, "version": version}

        return self._run(run, "Dispatch control failed")

    # Metrics

    def metrics(self):
        """Queue depth, oldest eligible age and lease counts; low-cardinality labels only."""

        def run():
            with self.bind.connect() as connection:
                now = self.clock.now(connection)
                depth = connection.execute(
                    text(
                        "SELECT state, resource_class, count(*) FROM fleet.jobs "
                        "GROUP BY state, resource_class"
                    )
                ).all()
                oldest = connection.execute(
                    text(
                        "SELECT resource_class, extract(epoch FROM (:now - min(eligible_at))) "
                        "FROM fleet.jobs WHERE state IN ('queued', 'retry_wait') "
                        "AND eligible_at <= :now GROUP BY resource_class"
                    ),
                    {"now": now},
                ).all()
                leases = connection.execute(
                    text(
                        "SELECT count(*) FILTER (WHERE lease_expires_at > :now), "
                        "count(*) FILTER (WHERE lease_expires_at <= :now) "
                        "FROM fleet.attempts WHERE finished_at IS NULL"
                    ),
                    {"now": now},
                ).one()
                return {
                    "jobs": [{"state": s, "resource_class": r, "count": n} for s, r, n in depth],
                    "oldest_eligible_seconds": {r: round(float(a), 3) for r, a in oldest},
                    "live_leases": leases[0],
                    "expired_leases": leases[1],
                }

        return self._run(run, "Queue metrics failed")


class _Raced(Exception):
    pass


def safe_integrity(operation):
    """Like safe, but a unique-key race becomes _Raced so the caller can look again."""
    try:
        return operation()
    except IntegrityError as exc:
        if "uq_receipts_key" in str(exc.orig) or "uq_audits_operation" in str(exc.orig):
            raise _Raced() from None
        raise VeriFlowError(f"Control action failed ({type(exc.orig).__name__})") from None
    except VeriFlowError:
        raise
    except Exception as exc:
        from sqlalchemy.exc import SQLAlchemyError

        if isinstance(exc, SQLAlchemyError):
            cause = getattr(exc, "orig", None) or exc
            raise VeriFlowError(f"Control action failed ({type(cause).__name__})") from None
        raise
