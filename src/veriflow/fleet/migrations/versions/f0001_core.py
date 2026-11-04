"""Fleet core state: tenants, policies, submissions, scans, jobs, attempts, results, events."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "f0001"
down_revision = None


def upgrade():
    op.create_table(
        "tenants",
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("tenant_id"),
        schema="fleet",
    )
    op.create_table(
        "events",
        sa.Column("cursor", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("aggregate", sa.String(length=16), nullable=False),
        sa.Column("aggregate_id", sa.String(length=64), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("transition", sa.String(length=64), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=True),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "aggregate IN ('submission','scan','job','policy','schedule','budget','dispatch')",
            name="ck_events_aggregate",
        ),
        sa.CheckConstraint("sequence >= 1", name="ck_events_sequence"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["fleet.tenants.tenant_id"], name="fk_events_tenant"
        ),
        sa.PrimaryKeyConstraint("cursor"),
        sa.UniqueConstraint("aggregate", "aggregate_id", "sequence", name="uq_events_sequence"),
        sa.UniqueConstraint("event_id"),
        schema="fleet",
    )
    op.create_index(
        "ix_events_aggregate_cursor",
        "events",
        ["aggregate_id", "cursor"],
        unique=False,
        schema="fleet",
    )
    op.create_index(
        "ix_events_tenant_cursor", "events", ["tenant_id", "cursor"], unique=False, schema="fleet"
    )
    op.create_table(
        "policies",
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=500), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["fleet.tenants.tenant_id"], name="fk_policies_tenant"
        ),
        sa.PrimaryKeyConstraint("policy_id"),
        sa.UniqueConstraint("tenant_id", "policy_id", name="uq_policies_tenant"),
        schema="fleet",
    )
    op.create_table(
        "policy_drafts",
        sa.Column("draft_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("based_on_version", sa.Integer(), nullable=True),
        sa.Column("settings", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("author", sa.String(length=128), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("revision >= 1", name="ck_drafts_revision"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["fleet.policies.tenant_id", "fleet.policies.policy_id"],
            name="fk_drafts_policy",
        ),
        sa.PrimaryKeyConstraint("draft_id"),
        sa.UniqueConstraint("tenant_id", "draft_id", name="uq_drafts_tenant"),
        schema="fleet",
    )
    op.create_table(
        "policy_versions",
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("settings", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("policy_digest", sa.String(length=64), nullable=False),
        sa.Column("template_id", sa.String(length=40), nullable=False),
        sa.Column("template_version", sa.Integer(), nullable=False),
        sa.Column("source_draft_id", sa.String(length=64), nullable=False),
        sa.Column("source_draft_revision", sa.Integer(), nullable=False),
        sa.Column("published_by", sa.String(length=128), nullable=False),
        sa.Column(
            "published_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retired_by", sa.String(length=128), nullable=True),
        sa.Column("retired_reason", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "(retired_at IS NULL) = (retired_reason IS NULL) AND (retired_at IS NULL) = (retired_by IS NULL)",
            name="ck_versions_retired",
        ),
        sa.CheckConstraint("version >= 1", name="ck_versions_version"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["fleet.policies.tenant_id", "fleet.policies.policy_id"],
            name="fk_versions_policy",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_draft_id"],
            ["fleet.policy_drafts.tenant_id", "fleet.policy_drafts.draft_id"],
            name="fk_versions_draft",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "policy_id", "version", name="pk_policy_versions"),
        sa.UniqueConstraint(
            "source_draft_id", "source_draft_revision", name="uq_versions_draft_rev"
        ),
        schema="fleet",
    )
    op.create_table(
        "submissions",
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("principal", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("payload_digest", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("policy_digest", sa.String(length=64), nullable=False),
        sa.Column("admitted", sa.Integer(), nullable=False),
        sa.Column("rejected", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("status IN ('accepted', 'rejected')", name="ck_submissions_status"),
        sa.CheckConstraint("admitted >= 0 AND rejected >= 0", name="ck_submissions_counts"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id", "policy_version"],
            [
                "fleet.policy_versions.tenant_id",
                "fleet.policy_versions.policy_id",
                "fleet.policy_versions.version",
            ],
            name="fk_submissions_version",
        ),
        sa.PrimaryKeyConstraint("submission_id"),
        sa.UniqueConstraint("tenant_id", "principal", "idempotency_key", name="uq_submissions_key"),
        sa.UniqueConstraint("tenant_id", "submission_id", name="uq_submissions_tenant"),
        schema="fleet",
    )
    op.create_table(
        "submission_items",
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("row_number", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("repository_id", sa.String(length=200), nullable=True),
        sa.Column("outcome", sa.String(length=16), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=True),
        sa.Column("source_request", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.CheckConstraint("outcome IN ('admitted', 'rejected')", name="ck_items_outcome"),
        sa.CheckConstraint("row_number >= 1", name="ck_items_row"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "submission_id"],
            ["fleet.submissions.tenant_id", "fleet.submissions.submission_id"],
            name="fk_items_submission",
        ),
        sa.PrimaryKeyConstraint("submission_id", "row_number"),
        sa.UniqueConstraint("tenant_id", "submission_id", "row_number", name="uq_items_tenant"),
        schema="fleet",
    )
    op.create_table(
        "scans",
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("row_number", sa.Integer(), nullable=False),
        sa.Column("repository_id", sa.String(length=200), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("policy_digest", sa.String(length=64), nullable=False),
        sa.Column("effective_policy", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("input_identity", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("desired_state", sa.String(length=16), nullable=False),
        sa.Column("control_version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("execution_epoch", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("expected_profiles", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "desired_state IN ('active', 'paused', 'cancelled')", name="ck_scans_desired"
        ),
        sa.CheckConstraint(
            "control_version >= 1 AND execution_epoch >= 1", name="ck_scans_versions"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id", "policy_version"],
            [
                "fleet.policy_versions.tenant_id",
                "fleet.policy_versions.policy_id",
                "fleet.policy_versions.version",
            ],
            name="fk_scans_version",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "submission_id", "row_number"],
            [
                "fleet.submission_items.tenant_id",
                "fleet.submission_items.submission_id",
                "fleet.submission_items.row_number",
            ],
            name="fk_scans_item",
        ),
        sa.PrimaryKeyConstraint("scan_id"),
        sa.UniqueConstraint("submission_id", "row_number", name="uq_scans_item"),
        sa.UniqueConstraint("tenant_id", "scan_id", name="uq_scans_tenant"),
        schema="fleet",
    )
    op.create_index(
        "ix_scans_tenant_status",
        "scans",
        ["tenant_id", "desired_state", "created_at"],
        unique=False,
        schema="fleet",
    )
    op.create_table(
        "jobs",
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("stage", sa.String(length=32), nullable=False),
        sa.Column("logical_key", sa.String(length=200), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("blocked_reason", sa.String(length=32), nullable=True),
        sa.Column("priority", sa.SmallInteger(), nullable=False),
        sa.Column(
            "eligible_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("resource_class", sa.String(length=40), nullable=False),
        sa.Column("required_capabilities", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("retry_limit", sa.SmallInteger(), nullable=False),
        sa.Column("attempts_used", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("execution_epoch", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(state = 'blocked') = (blocked_reason IS NOT NULL)", name="ck_jobs_blocked"
        ),
        sa.CheckConstraint(
            "blocked_reason IS NULL OR blocked_reason IN ('dependency','capability','budget','paused','dispatch_suspended')",
            name="ck_jobs_blocked_reason",
        ),
        sa.CheckConstraint("stage IN ('acquire', 'repository_scan')", name="ck_jobs_stage"),
        sa.CheckConstraint(
            "state IN ('blocked','queued','running','retry_wait','succeeded','failed','dead','cancelled')",
            name="ck_jobs_state",
        ),
        sa.CheckConstraint("attempts_used >= 0 AND execution_epoch >= 1", name="ck_jobs_counts"),
        sa.CheckConstraint("priority BETWEEN 0 AND 100", name="ck_jobs_priority"),
        sa.CheckConstraint("retry_limit BETWEEN 0 AND 10", name="ck_jobs_retry_limit"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scan_id"],
            ["fleet.scans.tenant_id", "fleet.scans.scan_id"],
            name="fk_jobs_scan",
        ),
        sa.PrimaryKeyConstraint("job_id"),
        sa.UniqueConstraint("scan_id", "logical_key", "execution_epoch", name="uq_jobs_logical"),
        sa.UniqueConstraint("tenant_id", "job_id", name="uq_jobs_tenant"),
        schema="fleet",
    )
    op.create_index(
        "ix_jobs_claimable",
        "jobs",
        ["resource_class", "priority", "eligible_at"],
        unique=False,
        schema="fleet",
        postgresql_where=sa.text("state IN ('queued', 'retry_wait')"),
    )
    op.create_index(
        "ix_jobs_tenant_state", "jobs", ["tenant_id", "state"], unique=False, schema="fleet"
    )
    op.create_table(
        "model_operations",
        sa.Column("operation_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("operation_key", sa.String(length=200), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("model_reference", sa.String(length=64), nullable=False),
        sa.Column("request_digest", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("reserved_micro_usd", sa.BigInteger(), nullable=False),
        sa.Column("charged_micro_usd", sa.BigInteger(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("kind IN ('advisory', 'discovery')", name="ck_operations_kind"),
        sa.CheckConstraint(
            "state IN ('reserved','dispatching','succeeded','known_failed','unknown','blocked')",
            name="ck_operations_state",
        ),
        sa.CheckConstraint(
            "reserved_micro_usd >= 0 AND (charged_micro_usd IS NULL OR charged_micro_usd >= 0)",
            name="ck_operations_money",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scan_id"],
            ["fleet.scans.tenant_id", "fleet.scans.scan_id"],
            name="fk_operations_scan",
        ),
        sa.PrimaryKeyConstraint("operation_id"),
        sa.UniqueConstraint("tenant_id", "operation_id", name="uq_operations_tenant"),
        sa.UniqueConstraint("tenant_id", "scan_id", "operation_key", name="uq_operations_key"),
        schema="fleet",
    )
    op.create_table(
        "attempts",
        sa.Column("attempt_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("owner", sa.String(length=128), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("execution_epoch", sa.Integer(), nullable=False),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("failure_category", sa.String(length=32), nullable=True),
        sa.CheckConstraint(
            "failure_category IS NULL OR failure_category IN ('lease_expired','deadline_exceeded','resource_exhausted','input_rejected','tool_failed','artifact_invalid','dependency_unavailable','cancelled','internal')",
            name="ck_attempts_failure",
        ),
        sa.CheckConstraint(
            "attempt_number >= 1 AND generation >= 1 AND execution_epoch >= 1",
            name="ck_attempts_counts",
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at", name="ck_attempts_finished"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["fleet.jobs.tenant_id", "fleet.jobs.job_id"],
            name="fk_attempts_job",
        ),
        sa.PrimaryKeyConstraint("attempt_id"),
        sa.UniqueConstraint(
            "job_id", "attempt_id", "execution_epoch", name="uq_attempts_job_epoch"
        ),
        sa.UniqueConstraint("job_id", "attempt_number", name="uq_attempts_number"),
        sa.UniqueConstraint("job_id", "generation", name="uq_attempts_generation"),
        sa.UniqueConstraint("tenant_id", "attempt_id", name="uq_attempts_tenant"),
        schema="fleet",
    )
    op.create_index(
        "ix_attempts_live_lease",
        "attempts",
        ["lease_expires_at"],
        unique=False,
        schema="fleet",
        postgresql_where=sa.text("finished_at IS NULL"),
    )
    op.create_table(
        "provider_attempts",
        sa.Column("operation_id", sa.String(length=64), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column(
            "dispatched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("charged_micro_usd", sa.BigInteger(), nullable=True),
        sa.CheckConstraint(
            "state IN ('dispatching','succeeded','known_failed','unknown')",
            name="ck_provider_state",
        ),
        sa.CheckConstraint("attempt_number >= 1", name="ck_provider_number"),
        sa.CheckConstraint(
            "charged_micro_usd IS NULL OR charged_micro_usd >= 0", name="ck_provider_money"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "operation_id"],
            ["fleet.model_operations.tenant_id", "fleet.model_operations.operation_id"],
            name="fk_provider_operation",
        ),
        sa.PrimaryKeyConstraint("operation_id", "attempt_number"),
        schema="fleet",
    )
    op.create_table(
        "log_chunks",
        sa.Column("attempt_id", sa.String(length=64), nullable=False),
        sa.Column("chunk_number", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("first_cursor", sa.BigInteger(), nullable=False),
        sa.Column("last_cursor", sa.BigInteger(), nullable=False),
        sa.Column("entries", sa.SmallInteger(), nullable=False),
        sa.Column("byte_length", sa.Integer(), nullable=False),
        sa.Column("object_key", sa.String(length=512), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("byte_length BETWEEN 1 AND 262144", name="ck_logs_bytes"),
        sa.CheckConstraint("entries BETWEEN 1 AND 200", name="ck_logs_entries"),
        sa.CheckConstraint("first_cursor <= last_cursor", name="ck_logs_cursor"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "attempt_id"],
            ["fleet.attempts.tenant_id", "fleet.attempts.attempt_id"],
            name="fk_logs_attempt",
        ),
        sa.PrimaryKeyConstraint("attempt_id", "chunk_number"),
        schema="fleet",
    )
    op.create_table(
        "progress_snapshots",
        sa.Column("attempt_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("last_sequence", sa.Integer(), nullable=False),
        sa.Column("phase", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("language", sa.String(length=32), nullable=True),
        sa.Column("profile", sa.String(length=80), nullable=True),
        sa.Column("completed_units", sa.BigInteger(), nullable=True),
        sa.Column("total_units", sa.BigInteger(), nullable=True),
        sa.Column("unit", sa.String(length=16), nullable=True),
        sa.Column("reason_code", sa.String(length=64), nullable=True),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "last_progress_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "completed_units IS NULL OR total_units IS NULL OR completed_units <= total_units",
            name="ck_progress_units",
        ),
        sa.CheckConstraint("last_sequence >= 0 AND generation >= 1", name="ck_progress_counts"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "attempt_id"],
            ["fleet.attempts.tenant_id", "fleet.attempts.attempt_id"],
            name="fk_progress_attempt",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scan_id"],
            ["fleet.scans.tenant_id", "fleet.scans.scan_id"],
            name="fk_progress_scan",
        ),
        sa.PrimaryKeyConstraint("attempt_id"),
        schema="fleet",
    )
    op.create_table(
        "results",
        sa.Column("result_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("execution_epoch", sa.Integer(), nullable=False),
        sa.Column("attempt_id", sa.String(length=64), nullable=False),
        sa.Column("manifest_digest", sa.String(length=64), nullable=False),
        sa.Column("manifest", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("provenance", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "published_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["job_id", "attempt_id", "execution_epoch"],
            [
                "fleet.attempts.job_id",
                "fleet.attempts.attempt_id",
                "fleet.attempts.execution_epoch",
            ],
            name="fk_results_attempt",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["fleet.jobs.tenant_id", "fleet.jobs.job_id"],
            name="fk_results_job",
        ),
        sa.PrimaryKeyConstraint("result_id"),
        sa.UniqueConstraint("job_id", "execution_epoch", name="uq_results_job_epoch"),
        sa.UniqueConstraint("tenant_id", "result_id", name="uq_results_tenant"),
        schema="fleet",
    )
    op.create_table(
        "coverage",
        sa.Column("result_id", sa.String(length=64), nullable=False),
        sa.Column("profile_id", sa.String(length=120), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=16), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "outcome IN ('completed', 'failed', 'skipped', 'unsupported')",
            name="ck_coverage_outcome",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "result_id"],
            ["fleet.results.tenant_id", "fleet.results.result_id"],
            name="fk_coverage_result",
        ),
        sa.PrimaryKeyConstraint("result_id", "profile_id"),
        schema="fleet",
    )


def downgrade():
    # Rollback is forward repair or restore from backup; a destructive downgrade loses data.
    raise NotImplementedError("Fleet schema downgrade is not supported; apply a forward fix")
