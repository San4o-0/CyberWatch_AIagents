"""add engagement_runs

Revision ID: 0008_engagement_runs
Revises: 0007_perf_indexes
Create Date: 2026-12-12
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008_engagement_runs"
down_revision: str | None = "0007_perf_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "engagement_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("engagement_id", sa.String(length=128), nullable=False),
        sa.Column("target_display", sa.String(length=2048), nullable=False),
        sa.Column("target_hash", sa.String(length=128), nullable=False),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("ledger_head", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_engagement_runs_user_id", "engagement_runs", ["user_id"])
    op.create_index("ix_engagement_runs_target_hash", "engagement_runs", ["target_hash"])
    op.create_index("ix_engagement_runs_user_created", "engagement_runs", ["user_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_engagement_runs_user_created", table_name="engagement_runs")
    op.drop_index("ix_engagement_runs_target_hash", table_name="engagement_runs")
    op.drop_index("ix_engagement_runs_user_id", table_name="engagement_runs")
    op.drop_table("engagement_runs")
