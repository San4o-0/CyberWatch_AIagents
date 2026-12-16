"""drop optional Triage sandbox column

Revision ID: 0009_drop_triage
Revises: 0008_engagement_runs
Create Date: 2026-12-15
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009_drop_triage"
down_revision: str | None = "0008_engagement_runs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_column("file_jobs", "triage")


def downgrade() -> None:
    op.add_column(
        "file_jobs",
        sa.Column(
            "triage",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
