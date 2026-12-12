"""add structured version ranges and chat product filters

Revision ID: c5e8a41f92b7
Revises: 9a7c4e2f61b0
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c5e8a41f92b7"
down_revision: Union[str, None] = "9a7c4e2f61b0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "affected_version_ranges",
        sa.Column("affected_product_id", sa.Uuid(), nullable=False),
        sa.Column("version_scheme", sa.String(40), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("introduced", sa.String(255), nullable=True),
        sa.Column("fixed", sa.String(255), nullable=True),
        sa.Column("last_affected", sa.String(255), nullable=True),
        sa.Column("start_including", sa.String(255), nullable=True),
        sa.Column("start_excluding", sa.String(255), nullable=True),
        sa.Column("end_including", sa.String(255), nullable=True),
        sa.Column("end_excluding", sa.String(255), nullable=True),
        sa.Column("excluded_versions", sa.JSON(), nullable=False),
        sa.Column("exact_versions", sa.JSON(), nullable=False),
        sa.Column("all_versions", sa.Boolean(), nullable=False),
        sa.Column("identity_hash", sa.String(64), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["affected_product_id"],
            ["affected_products.id"],
            ondelete="CASCADE",
            name=op.f("fk_affected_version_ranges_affected_product_id_affected_products"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_affected_version_ranges")),
        sa.UniqueConstraint(
            "affected_product_id", "identity_hash", name="affected_version_range_identity"
        ),
        sa.CheckConstraint(
            "introduced IS NOT NULL OR fixed IS NOT NULL OR last_affected IS NOT NULL "
            "OR start_including IS NOT NULL OR start_excluding IS NOT NULL "
            "OR end_including IS NOT NULL OR end_excluding IS NOT NULL "
            "OR all_versions = TRUE OR CAST(exact_versions AS TEXT) != '[]'",
            name="affected_version_range_has_evidence",
        ),
    )
    op.create_index(
        op.f("ix_affected_version_ranges_affected_product_id"),
        "affected_version_ranges",
        ["affected_product_id"],
        unique=False,
    )
    with op.batch_alter_table("telegram_chat_settings") as batch_op:
        batch_op.add_column(
            sa.Column(
                "vendor_product_filter",
                sa.JSON(),
                nullable=False,
                server_default=sa.text("'[]'"),
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("telegram_chat_settings") as batch_op:
        batch_op.drop_column("vendor_product_filter")
    op.drop_index(
        op.f("ix_affected_version_ranges_affected_product_id"),
        table_name="affected_version_ranges",
    )
    op.drop_table("affected_version_ranges")
