"""add user roles

Revision ID: 0006_user_roles
Revises: 0005_file_jobs
Create Date: 2026-12-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_user_roles"
down_revision: str | None = "0005_file_jobs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("role", sa.String(length=32), server_default="user", nullable=False),
    )


def downgrade() -> None:
    op.drop_column("users", "role")
