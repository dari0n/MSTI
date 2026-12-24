"""Telegram post templates per destination."""

from alembic import op
import sqlalchemy as sa

revision = "73acd189c210"
down_revision = "21922c33ade1"


def upgrade():
    op.add_column(
        "telegram_chat_settings",
        sa.Column("post_template", sa.Text(), nullable=False, server_default=""),
    )


def downgrade():
    op.drop_column("telegram_chat_settings", "post_template")
