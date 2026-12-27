"""Index feed ordering and exact URL matches."""

import sqlalchemy as sa
from alembic import op

revision = "df80a2319a17"
down_revision = "ab920bf45e01"


def upgrade():
    op.create_index(
        "ix_vulnerabilities_feed", "vulnerabilities", [sa.text("first_seen_at DESC"), "id"]
    )
    op.create_index(
        "ix_source_items_url", "source_items", ["canonical_url"], postgresql_using="hash"
    )


def downgrade():
    op.drop_index("ix_source_items_url", table_name="source_items")
    op.drop_index("ix_vulnerabilities_feed", table_name="vulnerabilities")
