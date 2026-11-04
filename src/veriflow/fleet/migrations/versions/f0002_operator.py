"""Operator state: submission previews, browser sessions, mutation receipts, audits."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "f0002"
down_revision = "f0001"


def upgrade():
    op.create_table(
        "browser_sessions",
        sa.Column("session_digest", sa.String(length=64), nullable=False),
        sa.Column("principal", sa.String(length=128), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("csrf_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("idle_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rotated_from", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "idle_expires_at <= absolute_expires_at AND absolute_expires_at > created_at",
            name="ck_sessions_expiry",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["fleet.tenants.tenant_id"], name="fk_sessions_tenant"
        ),
        sa.PrimaryKeyConstraint("session_digest"),
        schema="fleet",
    )
    op.create_index(
        "ix_sessions_absolute",
        "browser_sessions",
        ["absolute_expires_at"],
        unique=False,
        schema="fleet",
    )
    op.create_table(
        "configuration_audits",
        sa.Column("audit_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=True),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("operation", sa.String(length=64), nullable=False),
        sa.Column("operation_key", sa.String(length=200), nullable=False),
        sa.Column("target", sa.String(length=200), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=True),
        sa.Column("before_digest", sa.String(length=64), nullable=True),
        sa.Column("after_digest", sa.String(length=64), nullable=True),
        sa.Column("resource_version", sa.Integer(), nullable=True),
        sa.Column("succeeded", sa.Boolean(), nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("(scope = 'tenant') = (tenant_id IS NOT NULL)", name="ck_audits_tenant"),
        sa.CheckConstraint("scope IN ('fleet', 'tenant')", name="ck_audits_scope"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["fleet.tenants.tenant_id"], name="fk_audits_tenant"
        ),
        sa.PrimaryKeyConstraint("audit_id"),
        sa.UniqueConstraint("operation_key", name="uq_audits_operation"),
        schema="fleet",
    )
    op.create_index(
        "ix_audits_tenant_time",
        "configuration_audits",
        ["tenant_id", "occurred_at"],
        unique=False,
        schema="fleet",
    )
    op.create_table(
        "mutation_receipts",
        sa.Column("receipt_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("principal", sa.String(length=128), nullable=False),
        sa.Column("operation", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_digest", sa.String(length=64), nullable=False),
        sa.Column("status_code", sa.SmallInteger(), nullable=False),
        sa.Column("resource_id", sa.String(length=64), nullable=True),
        sa.Column("response", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("expires_at > created_at", name="ck_receipts_expiry"),
        sa.CheckConstraint("status_code BETWEEN 200 AND 599", name="ck_receipts_status"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["fleet.tenants.tenant_id"], name="fk_receipts_tenant"
        ),
        sa.PrimaryKeyConstraint("receipt_id"),
        sa.UniqueConstraint(
            "tenant_id", "principal", "operation", "idempotency_key", name="uq_receipts_key"
        ),
        schema="fleet",
    )
    op.create_table(
        "previews",
        sa.Column("preview_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("principal", sa.String(length=128), nullable=False),
        sa.Column("input_digest", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("config_versions", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("diagnostics", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("expires_at > created_at", name="ck_previews_expiry"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id", "policy_version"],
            [
                "fleet.policy_versions.tenant_id",
                "fleet.policy_versions.policy_id",
                "fleet.policy_versions.version",
            ],
            name="fk_previews_version",
        ),
        sa.PrimaryKeyConstraint("preview_id"),
        schema="fleet",
    )
    op.create_index("ix_previews_expires", "previews", ["expires_at"], unique=False, schema="fleet")


def downgrade():
    # Rollback is forward repair or restore from backup; a destructive downgrade loses data.
    raise NotImplementedError("Fleet schema downgrade is not supported; apply a forward fix")
