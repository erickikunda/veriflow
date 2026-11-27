"""Queue state: stage input on jobs and dispatch controls that claims obey."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "f0003"
down_revision = "f0002"


def upgrade():
    # Rows from before F03 have no input; they get an empty document, never a guessed source.
    op.add_column(
        "jobs",
        sa.Column(
            "input",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        schema="fleet",
    )
    op.alter_column("jobs", "input", server_default=None, schema="fleet")
    op.create_table(
        "dispatch_controls",
        sa.Column("control_key", sa.String(length=80), nullable=False),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=True),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("changed_by", sa.String(length=128), nullable=False),
        sa.Column(
            "changed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("scope IN ('fleet', 'tenant')", name="ck_dispatch_scope"),
        sa.CheckConstraint("mode IN ('normal', 'suspended', 'draining')", name="ck_dispatch_mode"),
        sa.CheckConstraint(
            "(scope = 'tenant') = (tenant_id IS NOT NULL)", name="ck_dispatch_tenant"
        ),
        sa.CheckConstraint("version >= 1", name="ck_dispatch_version"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["fleet.tenants.tenant_id"], name="fk_dispatch_tenant"
        ),
        sa.PrimaryKeyConstraint("control_key"),
        schema="fleet",
    )


def downgrade():
    # Rollback is forward repair or restore from backup; a destructive downgrade loses data.
    raise NotImplementedError("Fleet schema downgrade is not supported; apply a forward fix")
