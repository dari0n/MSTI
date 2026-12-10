from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import request_id_var
from app.models.system import AuditLog


async def add_audit(
    db: AsyncSession,
    *,
    actor_user_id: UUID | None,
    action: str,
    target_type: str,
    target_id: str,
    before: dict | None = None,
    after: dict | None = None,
    reason: str | None = None,
    actor_type: str = "USER",
) -> AuditLog:
    entry = AuditLog(
        actor_user_id=actor_user_id,
        actor_type=actor_type,
        action=action,
        target_type=target_type,
        target_id=target_id,
        reason=reason,
        request_id=request_id_var.get(),
        before_json=before,
        after_json=after,
    )
    db.add(entry)
    await db.flush()
    return entry
