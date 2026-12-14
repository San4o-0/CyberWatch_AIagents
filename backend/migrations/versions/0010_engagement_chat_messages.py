"""add persistent engagement chat messages

Revision ID: 0010_engagement_chat_messages
Revises: 0009_drop_triage
Create Date: 2026-12-15
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010_engagement_chat_messages"
down_revision: str | None = "0009_drop_triage"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "engagement_chat_messages",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("context_key", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_engagement_chat_messages_user_id", "engagement_chat_messages", ["user_id"])
    op.create_index(
        "ix_engagement_chat_messages_context_key", "engagement_chat_messages", ["context_key"]
    )
    op.create_index(
        "ix_engagement_chat_user_context_created",
        "engagement_chat_messages",
        ["user_id", "context_key", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_engagement_chat_user_context_created", table_name="engagement_chat_messages")
    op.drop_index("ix_engagement_chat_messages_context_key", table_name="engagement_chat_messages")
    op.drop_index("ix_engagement_chat_messages_user_id", table_name="engagement_chat_messages")
    op.drop_table("engagement_chat_messages")
