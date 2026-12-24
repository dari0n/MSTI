"""Per-user vulnerability favorites."""

import sqlalchemy as sa
from alembic import op

revision = "f710bd221ee3"
down_revision = "6ac13ee9db25"


def upgrade():
    op.create_table(
        "vulnerability_favorites",
        sa.Column(
            "user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column(
            "vulnerability_id",
            sa.Uuid(),
            sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("seen_version", sa.Integer(), nullable=False),
    )


def downgrade():
    op.drop_table("vulnerability_favorites")
