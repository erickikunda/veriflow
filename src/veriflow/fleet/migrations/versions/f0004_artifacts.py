"""Verified artifacts, publication projections and attempt-scoped input grants."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "f0004"
down_revision = "f0003"


def created_at():
    return sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        server_default=sa.text("now()"),
        nullable=False,
    )


def upgrade():
    op.create_table(
        "artifacts",
        sa.Column("artifact_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("attempt_id", sa.String(length=64), nullable=False),
        sa.Column("result_id", sa.String(length=64), nullable=False),
        sa.Column("path", sa.String(length=255), nullable=False),
        sa.Column("object_key", sa.String(length=512), nullable=False),
        sa.Column("object_version", sa.String(length=64), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("length", sa.BigInteger(), nullable=False),
        sa.Column("media_type", sa.String(length=40), nullable=False),
        sa.Column("access", sa.String(length=8), nullable=False),
        created_at(),
        sa.CheckConstraint("access IN ('report', 'source', 'log')", name="ck_artifacts_access"),
        sa.CheckConstraint("length >= 0", name="ck_artifacts_length"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "result_id"],
            ["fleet.results.tenant_id", "fleet.results.result_id"],
            name="fk_artifacts_result",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scan_id"],
            ["fleet.scans.tenant_id", "fleet.scans.scan_id"],
            name="fk_artifacts_scan",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "attempt_id"],
            ["fleet.attempts.tenant_id", "fleet.attempts.attempt_id"],
            name="fk_artifacts_attempt",
        ),
        sa.PrimaryKeyConstraint("artifact_id"),
        sa.UniqueConstraint("tenant_id", "artifact_id", name="uq_artifacts_tenant"),
        sa.UniqueConstraint("result_id", "path", name="uq_artifacts_path"),
        sa.UniqueConstraint("object_key", name="uq_artifacts_object"),
        schema="fleet",
    )
    op.create_index(
        "ix_artifacts_scan", "artifacts", ["tenant_id", "scan_id"], unique=False, schema="fleet"
    )
    op.create_index(
        "ix_artifacts_attempt", "artifacts", ["attempt_id"], unique=False, schema="fleet"
    )
    op.create_table(
        "result_projections",
        sa.Column("result_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("stage", sa.String(length=32), nullable=False),
        sa.Column("expected_profiles", sa.Integer(), nullable=False),
        sa.Column("coverage", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("files", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("total_bytes", sa.BigInteger(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "expected_profiles >= 0 AND total_bytes >= 0", name="ck_projection_counts"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "result_id"],
            ["fleet.results.tenant_id", "fleet.results.result_id"],
            name="fk_projection_result",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scan_id"],
            ["fleet.scans.tenant_id", "fleet.scans.scan_id"],
            name="fk_projection_scan",
        ),
        sa.PrimaryKeyConstraint("result_id"),
        schema="fleet",
    )
    op.create_index(
        "ix_projection_scan",
        "result_projections",
        ["tenant_id", "scan_id"],
        unique=False,
        schema="fleet",
    )
    op.create_table(
        "input_grants",
        sa.Column("grant_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("attempt_id", sa.String(length=64), nullable=False),
        sa.Column("artifact_id", sa.String(length=64), nullable=False),
        created_at(),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("expires_at > created_at", name="ck_grants_expiry"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "attempt_id"],
            ["fleet.attempts.tenant_id", "fleet.attempts.attempt_id"],
            name="fk_grants_attempt",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "artifact_id"],
            ["fleet.artifacts.tenant_id", "fleet.artifacts.artifact_id"],
            name="fk_grants_artifact",
        ),
        sa.PrimaryKeyConstraint("grant_id"),
        schema="fleet",
    )
    op.create_index(
        "ix_grants_expires", "input_grants", ["expires_at"], unique=False, schema="fleet"
    )


def downgrade():
    # Rollback is forward repair or restore from backup; a destructive downgrade loses data.
    raise NotImplementedError("Fleet schema downgrade is not supported; apply a forward fix")
