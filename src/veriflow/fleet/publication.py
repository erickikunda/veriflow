"""Verified publication, input grants, artifact reads and orphan reconciliation."""

import uuid
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import text

from veriflow.domain import VeriFlowError
from veriflow.fleet.artifacts import (
    ObjectMissing,
    can_read,
    decode_manifest,
    parse_key,
    scope_key,
    serving_headers,
    verified_chunks,
    verify,
)
from veriflow.fleet.contracts import API_PREFIX, ResultManifest
from veriflow.fleet.persistence import safe
from veriflow.fleet.queue import DatabaseClock, holds, lock_attempt, lost_authority
from veriflow.fleet.schemas import ArtifactReference, ContractRejected, InputGrant

GRANT_SECONDS = 300


def not_found():
    # Another tenant's artifact and a missing one look the same.
    return ContractRejected("not_found", 404, "Artifact not found")


@dataclass(frozen=True)
class VerifiedObject:
    """An object the publisher re-read and matched to its manifest file."""

    path: str
    object_key: str
    version: str
    sha256: str
    length: int


class Publisher:
    """Checks every object outside a transaction, then publishes through the queue service.

    Object versions are pinned at verification. A replacement after that point creates a new
    version; reads of the accepted version then fail as missing instead of serving other bytes.
    """

    def __init__(self, queue, store, root=""):
        self.queue, self.store, self.root = queue, store, root

    def publish(self, scope, manifest):
        if isinstance(manifest, bytes):
            manifest = decode_manifest(manifest)
        elif not isinstance(manifest, ResultManifest):
            manifest = ResultManifest.model_validate(manifest, strict=False)
        a = scope.authority
        if (
            manifest.tenant_id,
            manifest.scan_id,
            manifest.job_id,
            manifest.attempt_id,
            manifest.generation,
            manifest.execution_epoch,
        ) != (
            scope.tenant_id,
            scope.scan_id,
            a.job_id,
            a.attempt_id,
            a.generation,
            a.execution_epoch,
        ):
            raise ContractRejected("manifest_mismatch", 422, "Manifest does not match the attempt")
        if not self.queue.may_publish(a):
            # A stale worker gets no object reads; its uploads stay unreferenced.
            raise lost_authority()
        objects = []
        for item in manifest.files:
            key = scope_key(self.root, scope, item.path)
            info = verify(self.store, key, item.sha256, item.length)
            objects.append(VerifiedObject(item.path, key, info.version, item.sha256, item.length))
        return self.queue.complete(a, manifest, objects)


class ArtifactAccess:
    """Attempt-scoped input grants and tenant-scoped downloads of accepted objects."""

    def __init__(self, bind, store, clock=None, grant_seconds=GRANT_SECONDS):
        self.bind, self.store = bind, store
        self.clock = clock or DatabaseClock()
        self.grant_seconds = grant_seconds

    def _artifact(self, connection, tenant_id, artifact_id):
        return connection.execute(
            text("SELECT * FROM fleet.artifacts WHERE tenant_id = :t AND artifact_id = :a"),
            {"t": tenant_id, "a": artifact_id},
        ).first()

    def grant(self, authority, artifact_id):
        """Read access to one input the live claim names; nothing else is granted."""

        def run():
            with self.bind.begin() as connection:
                attempt = lock_attempt(connection, authority.attempt_id)
                now = self.clock.now(connection)
                if not holds(attempt, authority, now):
                    raise lost_authority()
                job = connection.execute(
                    text("SELECT tenant_id, input FROM fleet.jobs WHERE job_id = :j"),
                    {"j": authority.job_id},
                ).first()
                named = {
                    (job.input.get(part) or {}).get("artifact_id")
                    for part in ("archive", "receipt")
                }
                if artifact_id not in named:
                    raise not_found()
                row = self._artifact(connection, job.tenant_id, artifact_id)
                if row is None:
                    raise not_found()
                expires = min(now + timedelta(seconds=self.grant_seconds), attempt.lease_expires_at)
                grant_id = f"grant-{uuid.uuid4().hex[:24]}"
                connection.execute(
                    text(
                        "INSERT INTO fleet.input_grants (grant_id, tenant_id, attempt_id, "
                        "artifact_id, created_at, expires_at) VALUES (:g, :t, :a, :r, :now, :e)"
                    ),
                    {
                        "g": grant_id,
                        "t": job.tenant_id,
                        "a": attempt.attempt_id,
                        "r": artifact_id,
                        "now": now,
                        "e": expires,
                    },
                )
                return InputGrant(
                    grant_id=grant_id,
                    artifact=reference(row),
                    transport="service_stream",
                    url=f"{API_PREFIX}/internal/input-grants/{grant_id}/content",
                    expires_at=expires,
                )

        return safe(run, "Input grant failed")

    def grant_content(self, authority, grant_id):
        """The granted bytes for the same live attempt; the stream checks the SHA-256."""

        def run():
            with self.bind.connect() as connection:
                grant = connection.execute(
                    text("SELECT * FROM fleet.input_grants WHERE grant_id = :g"),
                    {"g": grant_id},
                ).first()
                attempt = connection.execute(
                    text("SELECT * FROM fleet.attempts WHERE attempt_id = :a"),
                    {"a": authority.attempt_id},
                ).first()
                now = self.clock.now(connection)
                if grant is None or grant.attempt_id != authority.attempt_id:
                    raise not_found()
                if not holds(attempt, authority, now) or grant.expires_at <= now:
                    raise ContractRejected("grant_expired", 410, "Input grant expired")
                return self._artifact(connection, grant.tenant_id, grant.artifact_id)

        row = safe(run, "Input grant read failed")
        return verified_chunks(
            self.store, row.object_key, row.object_version, row.sha256, row.length
        )

    def download(self, tenant_id, capabilities, artifact_id):
        """Headers and verified bytes of one accepted artifact of this tenant."""

        def run():
            with self.bind.connect() as connection:
                return self._artifact(connection, tenant_id, artifact_id)

        row = safe(run, "Artifact read failed")
        if row is None:
            raise not_found()
        if not can_read(capabilities, row.access):
            raise ContractRejected("forbidden", 403, "This artifact needs source access")
        headers = serving_headers(row.scan_id, row.path, row.media_type, row.length)
        return headers, verified_chunks(
            self.store, row.object_key, row.object_version, row.sha256, row.length
        )


def reference(row):
    return ArtifactReference(
        artifact_id=row.artifact_id,
        sha256=row.sha256,
        length=row.length,
        media_type=row.media_type,
    )


def orphan_report(bind, store, backend, *, limit=1000, after=None, apply=False, clock=None):
    """Classify one bounded page of stored objects; delete orphans only when enabled.

    An orphan is an unreferenced object of a finished attempt, older than the grace period.
    A finished attempt can publish nothing more: its result rows and its finish time commit
    together, so reading the attempt first and the references second sees both or neither.
    Objects of unknown attempts or unrecognized keys are reported and never deleted.
    """
    if apply and backend.orphan_cleanup != "delete":
        raise VeriFlowError("Orphan deletion is disabled; set orphan_cleanup to delete first")
    if not 1 <= limit <= 10_000:
        raise VeriFlowError("Orphan report limit must be between 1 and 10000")
    clock = clock or DatabaseClock()
    root = backend.prefix.strip("/")
    objects = store.list(f"{root}/tenants/" if root else "tenants/", after, limit)
    parsed = {info.key: parse_key(backend.prefix, info.key) for info in objects}
    attempt_ids = sorted({p["attempt_id"] for p in parsed.values() if p})

    def lookup():
        with bind.connect() as connection:
            now = clock.now(connection)
            attempts = {
                row.attempt_id: row
                for row in connection.execute(
                    text(
                        "SELECT a.attempt_id, a.tenant_id, a.job_id, a.generation, "
                        "a.finished_at, j.scan_id FROM fleet.attempts a JOIN fleet.jobs j "
                        "ON j.job_id = a.job_id WHERE a.attempt_id = ANY(:ids)"
                    ),
                    {"ids": attempt_ids},
                )
            }
            referenced = {
                row.object_key
                for row in connection.execute(
                    text(
                        "SELECT object_key FROM fleet.artifacts WHERE object_key = ANY(:keys) "
                        "UNION SELECT object_key FROM fleet.log_chunks "
                        "WHERE object_key = ANY(:keys)"
                    ),
                    {"keys": [info.key for info in objects]},
                )
            }
            return now, attempts, referenced

    now, attempts, referenced = safe(lookup, "Orphan lookup failed")
    grace = timedelta(seconds=backend.orphan_grace_seconds)
    counts = dict.fromkeys(
        (
            "referenced",
            "in_progress",
            "within_grace",
            "orphan",
            "unknown_attempt",
            "unrecognized",
            "deleted",
        ),
        0,
    )
    orphans = []
    for info in objects:
        found = parsed[info.key]
        attempt = attempts.get(found["attempt_id"]) if found else None
        if info.key in referenced:
            state = "referenced"
        elif found is None:
            state = "unrecognized"
        elif attempt is None or (
            attempt.tenant_id,
            attempt.scan_id,
            attempt.job_id,
            attempt.generation,
        ) != (found["tenant_id"], found["scan_id"], found["job_id"], found["generation"]):
            state = "unknown_attempt"
        elif attempt.finished_at is None:
            state = "in_progress"
        elif now - max(attempt.finished_at, info.created_at) < grace:
            state = "within_grace"
        else:
            state = "orphan"
        counts[state] += 1
        if state in {"orphan", "unknown_attempt", "unrecognized"}:
            orphans.append(
                {"key": info.key, "length": info.length, "state": state, "version": info.version}
            )
    if apply:
        for item in orphans:
            if item["state"] != "orphan":
                continue
            try:
                store.delete(item["key"], item["version"])
            except ObjectMissing:
                continue
            item["deleted"] = True
            counts["deleted"] += 1
    return {
        "dry_run": not apply,
        "cleanup": backend.orphan_cleanup,
        "grace_seconds": backend.orphan_grace_seconds,
        "scanned": len(objects),
        "counts": counts,
        "objects": orphans,
        "next_after": objects[-1].key if len(objects) == limit else None,
    }


def accepted_report(bind, store, *, limit=1000, after=None):
    """Accepted artifacts whose pinned object version is missing or changed; no repair."""
    if not 1 <= limit <= 10_000:
        raise VeriFlowError("Artifact check limit must be between 1 and 10000")

    def rows():
        with bind.connect() as connection:
            return connection.execute(
                text(
                    "SELECT artifact_id, tenant_id, object_key, object_version, length "
                    "FROM fleet.artifacts WHERE (CAST(:after AS text) IS NULL OR "
                    "artifact_id > :after) ORDER BY artifact_id LIMIT :limit"
                ),
                {"after": after, "limit": limit},
            ).all()

    problems = []
    found = safe(rows, "Artifact check failed")
    for row in found:
        info = store.stat(row.object_key)
        if info is None:
            problems.append({"artifact_id": row.artifact_id, "state": "missing"})
        elif info.version != row.object_version or info.length != row.length:
            problems.append({"artifact_id": row.artifact_id, "state": "replaced"})
    return {
        "checked": len(found),
        "problems": problems,
        "next_after": found[-1].artifact_id if len(found) == limit else None,
    }
