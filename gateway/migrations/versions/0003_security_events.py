"""Hash-chained security events.

Revision ID: 0003_security_events
Revises: 0002_tokens_sessions_mfa
Create Date: 2026-12-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_security_events"
down_revision: str | None = "0002_tokens_sessions_mfa"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "security_events",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("type", sa.String(64), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("ip", sa.String(45)),
        sa.Column("method", sa.String(10)),
        sa.Column("path", sa.String(256)),
        sa.Column("user_id", sa.String(36)),
        sa.Column("request_id", sa.String(32)),
        sa.Column("detail", sa.JSON(), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("hash", sa.String(64), nullable=False),
        sa.UniqueConstraint("hash", name="uq_security_events_hash"),
    )
    op.create_index("ix_security_events_occurred_at", "security_events", ["occurred_at"])
    op.create_index("ix_security_events_type", "security_events", ["type"])
    op.create_index("ix_security_events_ip", "security_events", ["ip"])


def downgrade() -> None:
    op.drop_table("security_events")
