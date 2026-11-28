"""Fleet PostgreSQL schema, bounded engines, migrations and the startup schema check."""

import re
from importlib.resources import files

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    MetaData,
    PrimaryKeyConstraint,
    SmallInteger,
    String,
    Table,
    UniqueConstraint,
    create_engine,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import SQLAlchemyError

from veriflow.domain import VeriFlowError

SCHEMA = "fleet"
VERSION_TABLE = "fleet_alembic_version"
HEAD = "f0005"
ROLE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
metadata = MetaData(schema=SCHEMA)
Json = JSONB()


def ts(name, nullable=False, now=False):
    return Column(
        name,
        DateTime(timezone=True),
        nullable=nullable,
        server_default=text("now()") if now else None,
    )


def ident(name, length=64, nullable=False, **kwargs):
    return Column(name, String(length), nullable=nullable, **kwargs)


def digest(name, nullable=False):
    return Column(name, String(64), nullable=nullable)


def tenant():
    return ident("tenant_id")


def fk(columns, table, targets, name):
    return ForeignKeyConstraint(
        columns, [f"{SCHEMA}.{table}.{target}" for target in targets], name=name
    )


Table("tenants", metadata, ident("tenant_id", primary_key=True), ts("created_at", now=True))

Table(
    "policies",
    metadata,
    ident("policy_id", primary_key=True),
    tenant(),
    Column("name", String(500), nullable=False),
    ident("created_by", 128),
    ts("created_at", now=True),
    fk(["tenant_id"], "tenants", ["tenant_id"], "fk_policies_tenant"),
    UniqueConstraint("tenant_id", "policy_id", name="uq_policies_tenant"),
)

Table(
    "policy_drafts",
    metadata,
    ident("draft_id", primary_key=True),
    tenant(),
    ident("policy_id"),
    Column("revision", Integer, nullable=False),
    Column("based_on_version", Integer),
    Column("settings", Json, nullable=False),
    ident("author", 128),
    ts("updated_at", now=True),
    fk(["tenant_id", "policy_id"], "policies", ["tenant_id", "policy_id"], "fk_drafts_policy"),
    UniqueConstraint("tenant_id", "draft_id", name="uq_drafts_tenant"),
    CheckConstraint("revision >= 1", name="ck_drafts_revision"),
)

Table(
    "policy_versions",
    metadata,
    tenant(),
    ident("policy_id"),
    Column("version", Integer, nullable=False),
    Column("settings", Json, nullable=False),
    digest("policy_digest"),
    ident("template_id", 40),
    Column("template_version", Integer, nullable=False),
    ident("source_draft_id"),
    Column("source_draft_revision", Integer, nullable=False),
    ident("published_by", 128),
    ts("published_at", now=True),
    ts("retired_at", nullable=True),
    ident("retired_by", 128, nullable=True),
    Column("retired_reason", String(500)),
    fk(["tenant_id", "policy_id"], "policies", ["tenant_id", "policy_id"], "fk_versions_policy"),
    fk(
        ["tenant_id", "source_draft_id"],
        "policy_drafts",
        ["tenant_id", "draft_id"],
        "fk_versions_draft",
    ),
    PrimaryKeyConstraint("tenant_id", "policy_id", "version", name="pk_policy_versions"),
    # Two concurrent publishes of one draft revision yield one version.
    UniqueConstraint("source_draft_id", "source_draft_revision", name="uq_versions_draft_rev"),
    CheckConstraint("version >= 1", name="ck_versions_version"),
    CheckConstraint(
        "(retired_at IS NULL) = (retired_reason IS NULL) "
        "AND (retired_at IS NULL) = (retired_by IS NULL)",
        name="ck_versions_retired",
    ),
)

Table(
    "submissions",
    metadata,
    ident("submission_id", primary_key=True),
    tenant(),
    ident("principal", 128),
    ident("idempotency_key", 128),
    digest("payload_digest"),
    ident("policy_id"),
    Column("policy_version", Integer, nullable=False),
    digest("policy_digest"),
    Column("admitted", Integer, nullable=False),
    Column("rejected", Integer, nullable=False),
    ident("status", 16),
    ts("created_at", now=True),
    fk(
        ["tenant_id", "policy_id", "policy_version"],
        "policy_versions",
        ["tenant_id", "policy_id", "version"],
        "fk_submissions_version",
    ),
    UniqueConstraint("tenant_id", "submission_id", name="uq_submissions_tenant"),
    UniqueConstraint("tenant_id", "principal", "idempotency_key", name="uq_submissions_key"),
    CheckConstraint("admitted >= 0 AND rejected >= 0", name="ck_submissions_counts"),
    CheckConstraint("status IN ('accepted', 'rejected')", name="ck_submissions_status"),
)

Table(
    "submission_items",
    metadata,
    ident("submission_id", primary_key=True),
    Column("row_number", Integer, primary_key=True),
    tenant(),
    ident("repository_id", 200, nullable=True),
    ident("outcome", 16),
    ident("code", nullable=True),
    Column("source_request", Json, nullable=False),
    fk(
        ["tenant_id", "submission_id"],
        "submissions",
        ["tenant_id", "submission_id"],
        "fk_items_submission",
    ),
    UniqueConstraint("tenant_id", "submission_id", "row_number", name="uq_items_tenant"),
    CheckConstraint("row_number >= 1", name="ck_items_row"),
    CheckConstraint("outcome IN ('admitted', 'rejected')", name="ck_items_outcome"),
)

Table(
    "scans",
    metadata,
    ident("scan_id", primary_key=True),
    tenant(),
    ident("submission_id"),
    Column("row_number", Integer, nullable=False),
    ident("repository_id", 200),
    ident("policy_id"),
    Column("policy_version", Integer, nullable=False),
    digest("policy_digest"),
    # The frozen effective settings, never only a pointer to a mutable draft.
    Column("effective_policy", Json, nullable=False),
    Column("input_identity", Json),
    ident("desired_state", 16),
    Column("control_version", Integer, nullable=False, server_default=text("1")),
    Column("execution_epoch", Integer, nullable=False, server_default=text("1")),
    Column("expected_profiles", Json),
    ts("created_at", now=True),
    ts("updated_at", now=True),
    fk(
        ["tenant_id", "submission_id", "row_number"],
        "submission_items",
        ["tenant_id", "submission_id", "row_number"],
        "fk_scans_item",
    ),
    fk(
        ["tenant_id", "policy_id", "policy_version"],
        "policy_versions",
        ["tenant_id", "policy_id", "version"],
        "fk_scans_version",
    ),
    UniqueConstraint("tenant_id", "scan_id", name="uq_scans_tenant"),
    UniqueConstraint("submission_id", "row_number", name="uq_scans_item"),
    CheckConstraint("desired_state IN ('active', 'paused', 'cancelled')", name="ck_scans_desired"),
    CheckConstraint("control_version >= 1 AND execution_epoch >= 1", name="ck_scans_versions"),
    Index("ix_scans_tenant_status", "tenant_id", "desired_state", "created_at"),
)

JOB_STATES = "'blocked','queued','running','retry_wait','succeeded','failed','dead','cancelled'"
Table(
    "jobs",
    metadata,
    ident("job_id", primary_key=True),
    tenant(),
    ident("scan_id"),
    ident("stage", 32),
    ident("logical_key", 200),
    ident("state", 16),
    ident("blocked_reason", 32, nullable=True),
    Column("priority", SmallInteger, nullable=False),
    ts("eligible_at", now=True),
    ident("resource_class", 40),
    Column("required_capabilities", Json, nullable=False),
    # The stage input a claim hands out: an approved source, or a verified archive.
    Column("input", Json, nullable=False),
    Column("retry_limit", SmallInteger, nullable=False),
    Column("attempts_used", Integer, nullable=False, server_default=text("0")),
    Column("execution_epoch", Integer, nullable=False),
    ts("created_at", now=True),
    ts("updated_at", now=True),
    fk(["tenant_id", "scan_id"], "scans", ["tenant_id", "scan_id"], "fk_jobs_scan"),
    UniqueConstraint("tenant_id", "job_id", name="uq_jobs_tenant"),
    # One job per logical step and epoch: no duplicate dependent jobs.
    UniqueConstraint("scan_id", "logical_key", "execution_epoch", name="uq_jobs_logical"),
    CheckConstraint(f"state IN ({JOB_STATES})", name="ck_jobs_state"),
    CheckConstraint("stage IN ('acquire', 'repository_scan')", name="ck_jobs_stage"),
    CheckConstraint("(state = 'blocked') = (blocked_reason IS NOT NULL)", name="ck_jobs_blocked"),
    CheckConstraint(
        "blocked_reason IS NULL OR blocked_reason IN "
        "('dependency','capability','budget','paused','dispatch_suspended')",
        name="ck_jobs_blocked_reason",
    ),
    CheckConstraint("priority BETWEEN 0 AND 100", name="ck_jobs_priority"),
    CheckConstraint("retry_limit BETWEEN 0 AND 10", name="ck_jobs_retry_limit"),
    CheckConstraint("attempts_used >= 0 AND execution_epoch >= 1", name="ck_jobs_counts"),
    Index(
        "ix_jobs_claimable",
        "resource_class",
        "priority",
        "eligible_at",
        postgresql_where=text("state IN ('queued', 'retry_wait')"),
    ),
    Index("ix_jobs_tenant_state", "tenant_id", "state"),
)

FAILURES = (
    "'lease_expired','deadline_exceeded','resource_exhausted','input_rejected','tool_failed',"
    "'artifact_invalid','dependency_unavailable','cancelled','internal'"
)
Table(
    "attempts",
    metadata,
    ident("attempt_id", primary_key=True),
    tenant(),
    ident("job_id"),
    Column("attempt_number", Integer, nullable=False),
    ident("owner", 128),
    Column("generation", Integer, nullable=False),
    Column("execution_epoch", Integer, nullable=False),
    ts("lease_expires_at"),
    ts("started_at", now=True),
    ts("finished_at", nullable=True),
    ident("failure_category", 32, nullable=True),
    # f0005: server time of the last accepted heartbeat (monitoring only).
    ts("last_heartbeat_at", nullable=True),
    fk(["tenant_id", "job_id"], "jobs", ["tenant_id", "job_id"], "fk_attempts_job"),
    UniqueConstraint("tenant_id", "attempt_id", name="uq_attempts_tenant"),
    UniqueConstraint("job_id", "attempt_number", name="uq_attempts_number"),
    UniqueConstraint("job_id", "generation", name="uq_attempts_generation"),
    UniqueConstraint("job_id", "attempt_id", "execution_epoch", name="uq_attempts_job_epoch"),
    CheckConstraint(
        "attempt_number >= 1 AND generation >= 1 AND execution_epoch >= 1",
        name="ck_attempts_counts",
    ),
    CheckConstraint(
        "finished_at IS NULL OR finished_at >= started_at", name="ck_attempts_finished"
    ),
    CheckConstraint(
        f"failure_category IS NULL OR failure_category IN ({FAILURES})",
        name="ck_attempts_failure",
    ),
    Index(
        "ix_attempts_live_lease",
        "lease_expires_at",
        postgresql_where=text("finished_at IS NULL"),
    ),
)

Table(
    "results",
    metadata,
    ident("result_id", primary_key=True),
    tenant(),
    ident("job_id"),
    Column("execution_epoch", Integer, nullable=False),
    ident("attempt_id"),
    digest("manifest_digest"),
    Column("manifest", Json, nullable=False),
    Column("provenance", Json, nullable=False),
    ts("published_at", now=True),
    fk(["tenant_id", "job_id"], "jobs", ["tenant_id", "job_id"], "fk_results_job"),
    # The accepted attempt must belong to this job and epoch.
    fk(
        ["job_id", "attempt_id", "execution_epoch"],
        "attempts",
        ["job_id", "attempt_id", "execution_epoch"],
        "fk_results_attempt",
    ),
    UniqueConstraint("tenant_id", "result_id", name="uq_results_tenant"),
    # Publication is unique per logical job and epoch.
    UniqueConstraint("job_id", "execution_epoch", name="uq_results_job_epoch"),
)

Table(
    "coverage",
    metadata,
    ident("result_id", primary_key=True),
    ident("profile_id", 120, primary_key=True),
    tenant(),
    ident("outcome", 16),
    ident("reason_code", nullable=True),
    fk(["tenant_id", "result_id"], "results", ["tenant_id", "result_id"], "fk_coverage_result"),
    CheckConstraint(
        "outcome IN ('completed', 'failed', 'skipped', 'unsupported')", name="ck_coverage_outcome"
    ),
)

Table(
    "events",
    metadata,
    Column("cursor", BigInteger, Identity(always=True), primary_key=True),
    ident("event_id", unique=True),
    tenant(),
    ident("aggregate", 16),
    ident("aggregate_id"),
    Column("sequence", Integer, nullable=False),
    ident("actor", 128),
    ident("transition"),
    ident("reason_code", nullable=True),
    ts("occurred_at", now=True),
    fk(["tenant_id"], "tenants", ["tenant_id"], "fk_events_tenant"),
    UniqueConstraint("aggregate", "aggregate_id", "sequence", name="uq_events_sequence"),
    CheckConstraint("sequence >= 1", name="ck_events_sequence"),
    CheckConstraint(
        "aggregate IN ('submission','scan','job','policy','schedule','budget','dispatch')",
        name="ck_events_aggregate",
    ),
    Index("ix_events_tenant_cursor", "tenant_id", "cursor"),
    Index("ix_events_aggregate_cursor", "aggregate_id", "cursor"),
)

Table(
    "progress_snapshots",
    metadata,
    ident("attempt_id", primary_key=True),
    tenant(),
    ident("scan_id"),
    Column("generation", Integer, nullable=False),
    Column("last_sequence", Integer, nullable=False),
    ident("phase", 16),
    ident("state", 16),
    ident("language", 32, nullable=True),
    ident("profile", 80, nullable=True),
    Column("completed_units", BigInteger),
    Column("total_units", BigInteger),
    ident("unit", 16, nullable=True),
    ident("reason_code", nullable=True),
    # f0005: digest of the update at last_sequence, to tell a duplicate from a conflict.
    digest("last_digest", nullable=True),
    ts("received_at", now=True),
    ts("observed_at"),
    ts("last_progress_at", now=True),
    fk(
        ["tenant_id", "attempt_id"],
        "attempts",
        ["tenant_id", "attempt_id"],
        "fk_progress_attempt",
    ),
    fk(["tenant_id", "scan_id"], "scans", ["tenant_id", "scan_id"], "fk_progress_scan"),
    CheckConstraint("last_sequence >= 0 AND generation >= 1", name="ck_progress_counts"),
    CheckConstraint(
        "completed_units IS NULL OR total_units IS NULL OR completed_units <= total_units",
        name="ck_progress_units",
    ),
)

Table(
    "log_chunks",
    metadata,
    ident("attempt_id", primary_key=True),
    Column("chunk_number", Integer, primary_key=True),
    tenant(),
    Column("first_cursor", BigInteger, nullable=False),
    Column("last_cursor", BigInteger, nullable=False),
    Column("entries", SmallInteger, nullable=False),
    Column("byte_length", Integer, nullable=False),
    Column("object_key", String(512), nullable=False),
    digest("sha256"),
    ts("created_at", now=True),
    fk(["tenant_id", "attempt_id"], "attempts", ["tenant_id", "attempt_id"], "fk_logs_attempt"),
    CheckConstraint("entries BETWEEN 1 AND 200", name="ck_logs_entries"),
    CheckConstraint("byte_length BETWEEN 1 AND 262144", name="ck_logs_bytes"),
    CheckConstraint("first_cursor <= last_cursor", name="ck_logs_cursor"),
)

Table(
    "model_operations",
    metadata,
    ident("operation_id", primary_key=True),
    tenant(),
    ident("scan_id"),
    ident("operation_key", 200),
    ident("kind", 16),
    ident("model_reference"),
    digest("request_digest"),
    ident("state", 16),
    Column("reserved_micro_usd", BigInteger, nullable=False),
    Column("charged_micro_usd", BigInteger),
    ts("created_at", now=True),
    ts("updated_at", now=True),
    fk(["tenant_id", "scan_id"], "scans", ["tenant_id", "scan_id"], "fk_operations_scan"),
    UniqueConstraint("tenant_id", "operation_id", name="uq_operations_tenant"),
    UniqueConstraint("tenant_id", "scan_id", "operation_key", name="uq_operations_key"),
    CheckConstraint("kind IN ('advisory', 'discovery')", name="ck_operations_kind"),
    CheckConstraint(
        "state IN ('reserved','dispatching','succeeded','known_failed','unknown','blocked')",
        name="ck_operations_state",
    ),
    CheckConstraint(
        "reserved_micro_usd >= 0 AND (charged_micro_usd IS NULL OR charged_micro_usd >= 0)",
        name="ck_operations_money",
    ),
)

Table(
    "provider_attempts",
    metadata,
    ident("operation_id", primary_key=True),
    Column("attempt_number", Integer, primary_key=True),
    tenant(),
    ident("state", 16),
    ts("dispatched_at", now=True),
    ts("finished_at", nullable=True),
    Column("charged_micro_usd", BigInteger),
    fk(
        ["tenant_id", "operation_id"],
        "model_operations",
        ["tenant_id", "operation_id"],
        "fk_provider_operation",
    ),
    CheckConstraint("attempt_number >= 1", name="ck_provider_number"),
    CheckConstraint(
        "state IN ('dispatching','succeeded','known_failed','unknown')", name="ck_provider_state"
    ),
    CheckConstraint(
        "charged_micro_usd IS NULL OR charged_micro_usd >= 0", name="ck_provider_money"
    ),
)

# f0002: operator-facing state.

Table(
    "previews",
    metadata,
    ident("preview_id", primary_key=True),
    tenant(),
    ident("principal", 128),
    digest("input_digest"),
    ident("policy_id"),
    Column("policy_version", Integer, nullable=False),
    Column("config_versions", Json, nullable=False),
    Column("diagnostics", Json, nullable=False),
    ts("created_at", now=True),
    ts("expires_at"),
    fk(
        ["tenant_id", "policy_id", "policy_version"],
        "policy_versions",
        ["tenant_id", "policy_id", "version"],
        "fk_previews_version",
    ),
    CheckConstraint("expires_at > created_at", name="ck_previews_expiry"),
    Index("ix_previews_expires", "expires_at"),
)

Table(
    "browser_sessions",
    metadata,
    # Only a digest of the opaque session ID is stored.
    Column("session_digest", String(64), primary_key=True),
    ident("principal", 128),
    tenant(),
    digest("csrf_digest"),
    ts("created_at", now=True),
    ts("last_seen_at", now=True),
    ts("idle_expires_at"),
    ts("absolute_expires_at"),
    ts("revoked_at", nullable=True),
    digest("rotated_from", nullable=True),
    fk(["tenant_id"], "tenants", ["tenant_id"], "fk_sessions_tenant"),
    CheckConstraint(
        "idle_expires_at <= absolute_expires_at AND absolute_expires_at > created_at",
        name="ck_sessions_expiry",
    ),
    Index("ix_sessions_absolute", "absolute_expires_at"),
)

Table(
    "mutation_receipts",
    metadata,
    ident("receipt_id", primary_key=True),
    tenant(),
    ident("principal", 128),
    ident("operation"),
    ident("idempotency_key", 128),
    digest("request_digest"),
    Column("status_code", SmallInteger, nullable=False),
    ident("resource_id", nullable=True),
    Column("response", Json, nullable=False),
    ts("created_at", now=True),
    ts("expires_at"),
    fk(["tenant_id"], "tenants", ["tenant_id"], "fk_receipts_tenant"),
    UniqueConstraint(
        "tenant_id", "principal", "operation", "idempotency_key", name="uq_receipts_key"
    ),
    CheckConstraint("status_code BETWEEN 200 AND 599", name="ck_receipts_status"),
    CheckConstraint("expires_at > created_at", name="ck_receipts_expiry"),
)

Table(
    "configuration_audits",
    metadata,
    ident("audit_id", primary_key=True),
    ident("tenant_id", nullable=True),
    ident("scope", 16),
    ident("actor", 128),
    ident("operation"),
    ident("operation_key", 200),
    ident("target", 200),
    Column("reason", String(500)),
    digest("before_digest", nullable=True),
    digest("after_digest", nullable=True),
    Column("resource_version", Integer),
    Column("succeeded", Boolean, nullable=False),
    ts("occurred_at", now=True),
    fk(["tenant_id"], "tenants", ["tenant_id"], "fk_audits_tenant"),
    UniqueConstraint("operation_key", name="uq_audits_operation"),
    CheckConstraint("scope IN ('fleet', 'tenant')", name="ck_audits_scope"),
    CheckConstraint("(scope = 'tenant') = (tenant_id IS NOT NULL)", name="ck_audits_tenant"),
    Index("ix_audits_tenant_time", "tenant_id", "occurred_at"),
)


# f0003: dispatch control for claims.

Table(
    "dispatch_controls",
    metadata,
    # "fleet" or "tenant:<tenant_id>"; one row per scope.
    ident("control_key", 80, primary_key=True),
    ident("scope", 16),
    ident("tenant_id", nullable=True),
    ident("mode", 16),
    Column("version", Integer, nullable=False),
    Column("reason", String(500), nullable=False),
    ident("changed_by", 128),
    ts("changed_at", now=True),
    fk(["tenant_id"], "tenants", ["tenant_id"], "fk_dispatch_tenant"),
    CheckConstraint("scope IN ('fleet', 'tenant')", name="ck_dispatch_scope"),
    CheckConstraint("mode IN ('normal', 'suspended', 'draining')", name="ck_dispatch_mode"),
    CheckConstraint("(scope = 'tenant') = (tenant_id IS NOT NULL)", name="ck_dispatch_tenant"),
    CheckConstraint("version >= 1", name="ck_dispatch_version"),
)


# f0004: verified artifacts, publication projections and input grants.

Table(
    "artifacts",
    metadata,
    ident("artifact_id", primary_key=True),
    tenant(),
    ident("scan_id"),
    ident("job_id"),
    ident("attempt_id"),
    ident("result_id"),
    Column("path", String(255), nullable=False),
    Column("object_key", String(512), nullable=False),
    ident("object_version"),
    digest("sha256"),
    Column("length", BigInteger, nullable=False),
    ident("media_type", 40),
    ident("access", 8),
    ts("created_at", now=True),
    fk(["tenant_id", "result_id"], "results", ["tenant_id", "result_id"], "fk_artifacts_result"),
    fk(["tenant_id", "scan_id"], "scans", ["tenant_id", "scan_id"], "fk_artifacts_scan"),
    fk(
        ["tenant_id", "attempt_id"],
        "attempts",
        ["tenant_id", "attempt_id"],
        "fk_artifacts_attempt",
    ),
    UniqueConstraint("tenant_id", "artifact_id", name="uq_artifacts_tenant"),
    UniqueConstraint("result_id", "path", name="uq_artifacts_path"),
    UniqueConstraint("object_key", name="uq_artifacts_object"),
    CheckConstraint("access IN ('report', 'source', 'log')", name="ck_artifacts_access"),
    CheckConstraint("length >= 0", name="ck_artifacts_length"),
    Index("ix_artifacts_scan", "tenant_id", "scan_id"),
    Index("ix_artifacts_attempt", "attempt_id"),
)

Table(
    "result_projections",
    metadata,
    ident("result_id", primary_key=True),
    tenant(),
    ident("scan_id"),
    ident("job_id"),
    ident("stage", 32),
    Column("expected_profiles", Integer, nullable=False),
    Column("coverage", Json, nullable=False),
    Column("files", Json, nullable=False),
    Column("total_bytes", BigInteger, nullable=False),
    ts("published_at"),
    fk(["tenant_id", "result_id"], "results", ["tenant_id", "result_id"], "fk_projection_result"),
    fk(["tenant_id", "scan_id"], "scans", ["tenant_id", "scan_id"], "fk_projection_scan"),
    CheckConstraint("expected_profiles >= 0 AND total_bytes >= 0", name="ck_projection_counts"),
    Index("ix_projection_scan", "tenant_id", "scan_id"),
)

Table(
    "input_grants",
    metadata,
    ident("grant_id", primary_key=True),
    tenant(),
    ident("attempt_id"),
    ident("artifact_id"),
    ts("created_at", now=True),
    ts("expires_at"),
    fk(["tenant_id", "attempt_id"], "attempts", ["tenant_id", "attempt_id"], "fk_grants_attempt"),
    fk(
        ["tenant_id", "artifact_id"],
        "artifacts",
        ["tenant_id", "artifact_id"],
        "fk_grants_artifact",
    ),
    CheckConstraint("expires_at > created_at", name="ck_grants_expiry"),
    Index("ix_grants_expires", "expires_at"),
)


# f0005: phase and profile milestones of each attempt, for the monitoring timeline.

Table(
    "attempt_milestones",
    metadata,
    ident("attempt_id", primary_key=True),
    Column("sequence", Integer, primary_key=True),
    tenant(),
    ident("scan_id"),
    Column("generation", Integer, nullable=False),
    ident("phase", 16),
    ident("state", 16),
    ident("language", 32, nullable=True),
    ident("profile", 80, nullable=True),
    Column("total_units", BigInteger),
    ident("unit", 16, nullable=True),
    ident("reason_code", nullable=True),
    ts("observed_at"),
    ts("received_at", now=True),
    fk(
        ["tenant_id", "attempt_id"],
        "attempts",
        ["tenant_id", "attempt_id"],
        "fk_milestones_attempt",
    ),
    fk(["tenant_id", "scan_id"], "scans", ["tenant_id", "scan_id"], "fk_milestones_scan"),
    CheckConstraint("sequence >= 1 AND generation >= 1", name="ck_milestones_counts"),
    Index("ix_milestones_scan", "tenant_id", "scan_id", "received_at"),
)


def safe(operation, message):
    """Run operation; database errors become VeriFlowError without URLs, SQL or values."""
    try:
        return operation()
    except VeriFlowError:
        raise
    except SQLAlchemyError as exc:
        # Pool and engine errors (TimeoutError, NoSuchModuleError) have no DBAPI orig.
        cause = getattr(exc, "orig", None) or exc
        raise VeriFlowError(f"{message} ({type(cause).__name__})") from None


def engine(url, settings):
    """A bounded pool; every session gets statement, lock and idle-transaction deadlines."""
    options = " ".join(
        [
            f"-c statement_timeout={settings.statement_timeout_ms}",
            f"-c lock_timeout={settings.lock_timeout_ms}",
            f"-c idle_in_transaction_session_timeout={settings.idle_in_transaction_timeout_ms}",
            "-c timezone=UTC",
        ]
    )
    return safe(
        lambda: create_engine(
            url,
            pool_size=settings.pool_size,
            max_overflow=settings.max_overflow,
            pool_timeout=settings.pool_timeout_seconds,
            pool_pre_ping=True,
            connect_args={"options": options, "connect_timeout": settings.connect_timeout_seconds},
            hide_parameters=True,
        ),
        "Fleet database engine could not be created",
    )


def alembic_config(connection):
    from alembic.config import Config

    config = Config()
    config.set_main_option("script_location", str(files("veriflow.fleet") / "migrations"))
    config.attributes["connection"] = connection
    return config


def revision(connection):
    """The recorded fleet schema revision, or None when the fleet schema was never migrated."""
    exists = connection.execute(
        text("SELECT to_regclass(:name)"), {"name": f"{SCHEMA}.{VERSION_TABLE}"}
    ).scalar()
    if exists is None:
        return None
    rows = connection.execute(text(f"SELECT version_num FROM {SCHEMA}.{VERSION_TABLE}")).all()
    if len(rows) != 1:
        raise VeriFlowError("Fleet schema version table is inconsistent")
    return rows[0][0]


def check_schema(bind):
    """Refuse to start unless the schema is exactly at HEAD; this never migrates."""

    def check():
        with bind.connect() as connection:
            return revision(connection)

    found = safe(check, "Fleet database is unavailable")
    if found is None:
        raise VeriFlowError("Fleet schema is not migrated; run veriflow fleet migrate")
    if found != HEAD:
        raise VeriFlowError(f"Fleet schema is at {found}; this release needs {HEAD}")
    return found


def migrate(bind, target="head"):
    """Upgrade with the migration role. Runtime replicas never call this."""
    from alembic import command

    def upgrade():
        with bind.begin() as connection:
            # Serialize concurrent migration runs on this database.
            connection.execute(text("SELECT pg_advisory_xact_lock(hashtext('veriflow_fleet'))"))
            connection.execute(text(f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}"))
            command.upgrade(alembic_config(connection), target)
            return revision(connection)

    return safe(upgrade, "Fleet migration failed")


def grant_runtime(bind, role):
    """Data access only for the runtime role: no DDL, no ownership, no schema creation."""
    if not ROLE.fullmatch(role):
        raise VeriFlowError("Runtime role name must be a plain lower-case identifier")

    def grant():
        with bind.begin() as connection:
            for statement in (
                f"GRANT USAGE ON SCHEMA {SCHEMA} TO {role}",
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {SCHEMA} TO {role}",
                f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA {SCHEMA} TO {role}",
                f"REVOKE ALL ON {SCHEMA}.{VERSION_TABLE} FROM {role}",
                f"GRANT SELECT ON {SCHEMA}.{VERSION_TABLE} TO {role}",
            ):
                connection.execute(text(statement))

    safe(grant, "Runtime grants failed")


def database_url(env_name):
    """The URL from the named environment variable; its value is never echoed."""
    import os

    value = os.environ.get(env_name or "")
    if not value:
        raise VeriFlowError(f"Set {env_name} to the fleet database URL")
    scheme, separator, rest = value.partition("://")
    if not separator or scheme not in {"postgresql", "postgresql+psycopg"}:
        raise VeriFlowError(f"{env_name} must be a postgresql:// URL")
    try:
        import psycopg  # noqa: F401
    except ImportError:
        raise VeriFlowError("Install the fleet extra: uv sync --extra fleet") from None
    return f"postgresql+psycopg://{rest}"
