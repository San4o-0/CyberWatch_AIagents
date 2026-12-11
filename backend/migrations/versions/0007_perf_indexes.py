"""add composite indexes for history, quotas and cleanup

Revision ID: 0007_perf_indexes
Revises: 0006_user_roles
Create Date: 2026-12-11
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0007_perf_indexes"
down_revision: str | None = "0006_user_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

INDEXES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("ix_agent_runs_user_started", "agent_runs", ("user_id", "started_at")),
    ("ix_checks_user_created", "checks", ("user_id", "created_at")),
    ("ix_checks_user_kind_created", "checks", ("user_id", "kind", "created_at")),
    ("ix_site_audits_user_created", "site_audits", ("user_id", "created_at")),
    ("ix_lab_scans_user_created", "lab_scans", ("user_id", "created_at")),
    ("ix_file_jobs_user_created", "file_jobs", ("user_id", "created_at")),
    ("ix_file_jobs_status_poll", "file_jobs", ("status", "next_poll_at")),
    ("ix_pending_actions_state_expires", "pending_actions", ("state", "expires_at")),
    ("ix_service_cache_fetched", "service_cache", ("fetched_at",)),
    ("ix_chat_messages_conversation_created", "chat_messages", ("conversation_id", "created_at")),
    ("ix_conversations_user_updated", "conversations", ("user_id", "updated_at")),
)


def upgrade() -> None:
    for name, table, columns in INDEXES:
        op.create_index(name, table, list(columns))


def downgrade() -> None:
    for name, table, _ in reversed(INDEXES):
        op.drop_index(name, table_name=table)
