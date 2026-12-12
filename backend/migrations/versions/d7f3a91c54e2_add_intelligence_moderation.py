"""add transactional intelligence moderation

Revision ID: d7f3a91c54e2
Revises: c5e8a41f92b7
"""

from typing import Sequence, Union
import uuid

import sqlalchemy as sa
from alembic import op

revision: str = "d7f3a91c54e2"
down_revision: Union[str, None] = "c5e8a41f92b7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "moderation_queue",
        sa.Column("chat_id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_revision", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=40), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=True),
        sa.Column("reason_code", sa.String(length=40), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("decided_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("publication_id", sa.Uuid(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'REJECTED')",
            name="moderation_status",
        ),
        sa.ForeignKeyConstraint(
            ["chat_id"], ["telegram_chats.id"], name=op.f("fk_moderation_queue_chat_id_telegram_chats")
        ),
        sa.ForeignKeyConstraint(
            ["decided_by_user_id"], ["users.id"], name=op.f("fk_moderation_queue_decided_by_user_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["publication_id"],
            ["telegram_publications.id"],
            name=op.f("fk_moderation_queue_publication_id_telegram_publications"),
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_moderation_queue_vulnerability_id_vulnerabilities"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_moderation_queue")),
        sa.UniqueConstraint(
            "chat_id",
            "vulnerability_id",
            "vulnerability_revision",
            "kind",
            name="moderation_item_revision",
        ),
    )
    op.create_index(op.f("ix_moderation_queue_chat_id"), "moderation_queue", ["chat_id"])
    op.create_index(
        op.f("ix_moderation_queue_publication_id"), "moderation_queue", ["publication_id"]
    )
    op.create_index(op.f("ix_moderation_queue_status"), "moderation_queue", ["status"])
    op.create_index(op.f("ix_moderation_queue_subject"), "moderation_queue", ["subject"])
    op.create_index(
        op.f("ix_moderation_queue_vulnerability_id"), "moderation_queue", ["vulnerability_id"]
    )
    op.create_table(
        "moderation_history",
        sa.Column("item_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=20), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"], name=op.f("fk_moderation_history_actor_user_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["item_id"],
            ["moderation_queue.id"],
            ondelete="CASCADE",
            name=op.f("fk_moderation_history_item_id_moderation_queue"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_moderation_history")),
    )
    op.create_index(op.f("ix_moderation_history_item_id"), "moderation_history", ["item_id"])

    connection = op.get_bind()
    permission_table = sa.table(
        "permissions",
        sa.column("id", sa.Uuid),
        sa.column("code", sa.String),
        sa.column("description", sa.String),
    )
    codes = ("moderation:read", "moderation:approve")
    permission_ids = {code: uuid.uuid4() for code in codes}
    op.bulk_insert(
        permission_table,
        [
            {"id": permission_ids[code], "code": code, "description": code}
            for code in codes
        ],
    )
    admin_id = connection.execute(sa.text("SELECT id FROM roles WHERE code='ADMIN'")).scalar()
    if admin_id:
        role_permissions = sa.table(
            "role_permissions",
            sa.column("role_id", sa.Uuid),
            sa.column("permission_id", sa.Uuid),
        )
        op.bulk_insert(
            role_permissions,
            [
                {"role_id": admin_id, "permission_id": permission_id}
                for permission_id in permission_ids.values()
            ],
        )


def downgrade() -> None:
    op.execute(
        "DELETE FROM role_permissions WHERE permission_id IN "
        "(SELECT id FROM permissions WHERE code IN ('moderation:read','moderation:approve'))"
    )
    op.execute("DELETE FROM permissions WHERE code IN ('moderation:read','moderation:approve')")
    op.drop_index(op.f("ix_moderation_history_item_id"), table_name="moderation_history")
    op.drop_table("moderation_history")
    op.drop_index(op.f("ix_moderation_queue_vulnerability_id"), table_name="moderation_queue")
    op.drop_index(op.f("ix_moderation_queue_subject"), table_name="moderation_queue")
    op.drop_index(op.f("ix_moderation_queue_status"), table_name="moderation_queue")
    op.drop_index(op.f("ix_moderation_queue_publication_id"), table_name="moderation_queue")
    op.drop_index(op.f("ix_moderation_queue_chat_id"), table_name="moderation_queue")
    op.drop_table("moderation_queue")
