"""Private STIX bulletin inbox."""

import sqlalchemy as sa
from alembic import op

revision = "6ac13ee9db25"
down_revision = "b3f7a21c9d54"


def upgrade():
    op.create_table(
        "stix_bulletins",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("modified", sa.DateTime(timezone=True), nullable=False),
        sa.Column("imported", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reviewed", sa.Boolean(), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )
    op.create_index("ix_stix_bulletins_imported", "stix_bulletins", ["imported"])


def downgrade():
    op.drop_table("stix_bulletins")
