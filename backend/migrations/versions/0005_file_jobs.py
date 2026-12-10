"""add file analysis jobs

Revision ID: 0005_file_jobs
Revises: 0004_oauth_accounts
Create Date: 2026-12-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_file_jobs"
down_revision: str | None = "0004_oauth_accounts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    jsonb = postgresql.JSONB(astext_type=sa.Text())
    op.create_table(
        "file_jobs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("check_id", sa.Uuid(), nullable=True),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("static_report", jsonb, nullable=False),
        sa.Column("virustotal", jsonb, nullable=False),
        sa.Column("triage", jsonb, nullable=False),
        sa.Column("next_poll_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["check_id"], ["checks.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_file_jobs_user_id", "file_jobs", ["user_id"])
    op.create_index("ix_file_jobs_check_id", "file_jobs", ["check_id"])
    op.create_index("ix_file_jobs_sha256", "file_jobs", ["sha256"])


def downgrade() -> None:
    op.drop_index("ix_file_jobs_sha256", table_name="file_jobs")
    op.drop_index("ix_file_jobs_check_id", table_name="file_jobs")
    op.drop_index("ix_file_jobs_user_id", table_name="file_jobs")
    op.drop_table("file_jobs")
