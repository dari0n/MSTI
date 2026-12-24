"""A source may revert to a previously published version."""

import sqlalchemy as sa
from alembic import op

revision = "b1af53ec2749"
down_revision = "f710bd221ee3"
TABLE = "vulnerability_snapshots"


def upgrade():
    with op.batch_alter_table(TABLE) as batch:
        batch.drop_constraint("vulnerability_snapshot_hash", type_="unique")
        batch.add_column(sa.Column("revision", sa.Integer(), nullable=True))
        batch.create_unique_constraint("uq_snapshot_revision", ["vulnerability_id", "revision"])


def downgrade():
    # Refuse destructive history truncation if A -> B -> A has occurred.
    duplicate = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT 1 FROM vulnerability_snapshots GROUP BY vulnerability_id, "
                "source_item_id, content_hash HAVING COUNT(*) > 1 LIMIT 1"
            )
        )
        .first()
    )
    if duplicate:
        raise RuntimeError("Repeated historical snapshots cannot fit the previous schema")
    with op.batch_alter_table(TABLE) as batch:
        batch.drop_constraint("uq_snapshot_revision", type_="unique")
        batch.drop_column("revision")
        batch.create_unique_constraint(
            "vulnerability_snapshot_hash", ["vulnerability_id", "source_item_id", "content_hash"]
        )
