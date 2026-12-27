"""Keep analyst decisions separate from imported STIX content."""

import sqlalchemy as sa
from alembic import op

revision = "ab920bf45e01"
down_revision = "cc31ad470d81"


def upgrade():
    op.add_column(
        "stix_bulletins",
        sa.Column("decision", sa.String(24), nullable=False, server_default="unknown"),
    )
    op.add_column(
        "stix_bulletins", sa.Column("revision", sa.Integer(), nullable=False, server_default="1")
    )
    op.add_column("stix_bulletins", sa.Column("first_import", sa.DateTime(timezone=True)))
    op.add_column(
        "telegram_chat_settings",
        sa.Column("signal_alerts", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade():
    op.drop_column("telegram_chat_settings", "signal_alerts")
    for name in ("first_import", "revision", "decision"):
        op.drop_column("stix_bulletins", name)
