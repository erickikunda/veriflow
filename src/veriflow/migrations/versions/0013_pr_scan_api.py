"""PR-scan API requests, their ordered events and hashed API tokens in their own tables."""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"


def upgrade():
    op.create_table(
        "api_tokens",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("token_sha256", sa.String(64), nullable=False, unique=True),
        sa.Column("label", sa.String(100), nullable=False),
        sa.Column("repo_patterns", sa.JSON(), nullable=False),
        sa.Column("may_comment", sa.Boolean(), nullable=False),
        sa.Column("rate_limit_per_minute", sa.Integer(), nullable=False),
        sa.Column("disabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
    )
    op.create_table(
        "pr_scan_requests",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("token_id", sa.String(36), sa.ForeignKey("api_tokens.id"), nullable=False),
        sa.Column("idempotency_key", sa.String(200), nullable=True),
        sa.Column("body_sha256", sa.String(64), nullable=False),
        sa.Column("dedup_key", sa.String(64), nullable=False),
        sa.Column("request_key", sa.String(64), nullable=True),
        sa.Column("repository", sa.String(400), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("pr_url", sa.String(2048), nullable=False),
        sa.Column("request", sa.JSON(), nullable=False),
        sa.Column("state", sa.String(30), nullable=False),
        sa.Column("head_sha", sa.String(64), nullable=True),
        sa.Column("veriflow_run_id", sa.String(36), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("cancel_requested", sa.Boolean(), nullable=False),
        sa.Column("reused_from", sa.String(36), nullable=True),
        sa.Column("result_sha256", sa.String(64), nullable=True),
        sa.Column("error", sa.String(500), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.Column("started_at", sa.String(40), nullable=True),
        sa.Column("finished_at", sa.String(40), nullable=True),
        sa.UniqueConstraint("token_id", "idempotency_key"),
    )
    op.create_index("ix_pr_scan_requests_state", "pr_scan_requests", ["state"])
    op.create_index("ix_pr_scan_requests_dedup_key", "pr_scan_requests", ["dedup_key"])
    op.create_index("ix_pr_scan_requests_request_key", "pr_scan_requests", ["request_key"])
    op.create_index("ix_pr_scan_requests_repository", "pr_scan_requests", ["repository"])
    op.create_table(
        "pr_scan_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "request_id", sa.String(36), sa.ForeignKey("pr_scan_requests.id"), nullable=False
        ),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.Column("kind", sa.String(40), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )
    op.create_index("ix_pr_scan_events_request_id", "pr_scan_events", ["request_id"])


def downgrade():
    op.drop_table("pr_scan_events")
    op.drop_table("pr_scan_requests")
    op.drop_table("api_tokens")
