"""Verdict cache: an evidence digest names the triage call whose decision may be reused."""

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"


def upgrade():
    op.create_table(
        "triage_cache",
        sa.Column("evidence_sha256", sa.String(64), primary_key=True),
        sa.Column("call_id", sa.String(36), sa.ForeignKey("triage_calls.id"), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
    )


def downgrade():
    op.drop_table("triage_cache")
