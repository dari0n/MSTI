"""Opt-in Telegram channel automation."""

import sqlalchemy as sa
from alembic import op

revision = "ab41d5732e51"
down_revision = "73acd189c210"


def upgrade():
    op.add_column(
        "telegram_chat_settings",
        sa.Column("daily_at", sa.String(5), nullable=False, server_default=""),
    )
    op.add_column(
        "telegram_chat_settings",
        sa.Column("edit_updates", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade():
    op.drop_column("telegram_chat_settings", "edit_updates")
    op.drop_column("telegram_chat_settings", "daily_at")
