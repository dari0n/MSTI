"""add user administration permissions

Revision ID: b3f7a21c9d54
Revises: e8a2c4f61b37
"""

import uuid
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import insert as pg_insert

revision: str = "b3f7a21c9d54"
down_revision: Union[str, None] = "e8a2c4f61b37"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

PERMISSIONS = (
    (
        uuid.UUID("0f8db6ec-90cf-4e1f-b38a-cf6de12c4e0a"),
        "user:read",
        "Read user accounts and roles",
    ),
    (uuid.UUID("7b135068-e89d-4e6c-b4b1-1f564f164f58"), "user:write", "Change user roles"),
)

permissions = sa.table(
    "permissions",
    sa.column("id", sa.Uuid),
    sa.column("code", sa.String),
    sa.column("description", sa.String),
)
roles = sa.table("roles", sa.column("id", sa.Uuid), sa.column("code", sa.String))
role_permissions = sa.table(
    "role_permissions",
    sa.column("role_id", sa.Uuid),
    sa.column("permission_id", sa.Uuid),
)


def upgrade() -> None:
    connection = op.get_bind()
    for permission_id, code, description in PERMISSIONS:
        connection.execute(
            pg_insert(permissions)
            .values(id=permission_id, code=code, description=description)
            .on_conflict_do_nothing()
        )
    admin_role_id = connection.scalar(sa.select(roles.c.id).where(roles.c.code == "ADMIN"))
    if admin_role_id is not None:
        for permission_id, _, _ in PERMISSIONS:
            connection.execute(
                pg_insert(role_permissions)
                .values(role_id=admin_role_id, permission_id=permission_id)
                .on_conflict_do_nothing()
            )


def downgrade() -> None:
    connection = op.get_bind()
    permission_ids = [item[0] for item in PERMISSIONS]
    connection.execute(
        role_permissions.delete().where(role_permissions.c.permission_id.in_(permission_ids))
    )
    connection.execute(permissions.delete().where(permissions.c.id.in_(permission_ids)))
