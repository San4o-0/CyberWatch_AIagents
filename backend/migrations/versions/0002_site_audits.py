"""add site audits

Revision ID: 0002_site_audits
Revises: 0001_initial
Create Date: 2026-12-04
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_site_audits"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "site_audits",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("target_display", sa.String(length=2048), nullable=False),
        sa.Column("target_hash", sa.String(length=128), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("sources", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_site_audits_user_id", "site_audits", ["user_id"], unique=False)
    op.create_index("ix_site_audits_target_hash", "site_audits", ["target_hash"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_site_audits_target_hash", table_name="site_audits")
    op.drop_index("ix_site_audits_user_id", table_name="site_audits")
    op.drop_table("site_audits")
