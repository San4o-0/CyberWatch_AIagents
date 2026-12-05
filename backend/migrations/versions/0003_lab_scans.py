"""add lab scans

Revision ID: 0003_lab_scans
Revises: 0002_site_audits
Create Date: 2026-12-05
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_lab_scans"
down_revision: str | None = "0002_site_audits"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "lab_scans",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("target_display", sa.String(length=2048), nullable=False),
        sa.Column("target_hash", sa.String(length=128), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_lab_scans_user_id", "lab_scans", ["user_id"], unique=False)
    op.create_index("ix_lab_scans_target_hash", "lab_scans", ["target_hash"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_lab_scans_target_hash", table_name="lab_scans")
    op.drop_index("ix_lab_scans_user_id", table_name="lab_scans")
    op.drop_table("lab_scans")
