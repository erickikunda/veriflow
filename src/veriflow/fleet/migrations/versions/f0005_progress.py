"""Heartbeat time, progress duplicate detection and attempt milestones for monitoring."""

import sqlalchemy as sa
from alembic import op

revision = "f0005"
down_revision = "f0004"


def upgrade():
    op.add_column(
        "attempts",
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        schema="fleet",
    )
    op.add_column(
        "progress_snapshots",
        sa.Column("last_digest", sa.String(length=64), nullable=True),
        schema="fleet",
    )
    op.create_table(
        "attempt_milestones",
        sa.Column("attempt_id", sa.String(length=64), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("phase", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("language", sa.String(length=32), nullable=True),
        sa.Column("profile", sa.String(length=80), nullable=True),
        sa.Column("total_units", sa.BigInteger(), nullable=True),
        sa.Column("unit", sa.String(length=16), nullable=True),
        sa.Column("reason_code", sa.String(length=64), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("sequence >= 1 AND generation >= 1", name="ck_milestones_counts"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "attempt_id"],
            ["fleet.attempts.tenant_id", "fleet.attempts.attempt_id"],
            name="fk_milestones_attempt",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scan_id"],
            ["fleet.scans.tenant_id", "fleet.scans.scan_id"],
            name="fk_milestones_scan",
        ),
        sa.PrimaryKeyConstraint("attempt_id", "sequence"),
        schema="fleet",
    )
    op.create_index(
        "ix_milestones_scan",
        "attempt_milestones",
        ["tenant_id", "scan_id", "received_at"],
        unique=False,
        schema="fleet",
    )


def downgrade():
    # Rollback is forward repair or restore from backup; a destructive downgrade loses data.
    raise NotImplementedError("Fleet schema downgrade is not supported; apply a forward fix")
