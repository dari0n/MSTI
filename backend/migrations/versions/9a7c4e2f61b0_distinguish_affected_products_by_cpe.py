"""distinguish affected products by CPE

Revision ID: 9a7c4e2f61b0
Revises: 4f99a52d7c10
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "9a7c4e2f61b0"
down_revision: Union[str, None] = "4f99a52d7c10"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("UPDATE affected_products SET cpe23 = '' WHERE cpe23 IS NULL")
    with op.batch_alter_table("affected_products") as batch_op:
        batch_op.drop_constraint("affected_product_identity", type_="unique")
        batch_op.alter_column("cpe23", existing_type=sa.String(length=1000), nullable=False)
        batch_op.create_unique_constraint(
            "affected_product_identity",
            ["vulnerability_id", "source_item_id", "vendor", "product", "cpe23"],
        )


def downgrade() -> None:
    with op.batch_alter_table("affected_products") as batch_op:
        batch_op.drop_constraint("affected_product_identity", type_="unique")
        batch_op.alter_column("cpe23", existing_type=sa.String(length=1000), nullable=True)
        batch_op.create_unique_constraint(
            "affected_product_identity",
            ["vulnerability_id", "source_item_id", "vendor", "product"],
        )
