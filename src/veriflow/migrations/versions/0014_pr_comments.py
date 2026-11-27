"""One VeriFlow comment per pull request, and the comment state of each PR-scan run."""

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"


def upgrade():
    op.create_table(
        "pr_comments",
        sa.Column("pull", sa.String(420), primary_key=True),
        sa.Column("comment_id", sa.BigInteger(), nullable=True),
        sa.Column("comment_url", sa.String(2048), nullable=True),
        sa.Column("last_run_id", sa.String(36), nullable=True),
        sa.Column("last_run_created_at", sa.String(40), nullable=True),
        sa.Column("last_head_sha", sa.String(64), nullable=True),
        sa.Column("body_sha256", sa.String(64), nullable=True),
        sa.Column("updated_at", sa.String(40), nullable=False),
    )
    with op.batch_alter_table("pr_scan_requests") as batch:
        batch.add_column(sa.Column("comment_state", sa.String(30), nullable=True))
        batch.add_column(sa.Column("comment_url", sa.String(2048), nullable=True))


def downgrade():
    with op.batch_alter_table("pr_scan_requests") as batch:
        batch.drop_column("comment_url")
        batch.drop_column("comment_state")
    op.drop_table("pr_comments")
