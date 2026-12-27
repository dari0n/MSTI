from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select

from app.api.deps import DB, require_permission
from app.core import permissions
from app.core.errors import not_found
from app.models.system import AuditLog
from app.schemas.common import AuditOut
from app.services.auth import AuthContext

router = APIRouter(prefix="/audit", tags=["Audit"])
AuditRead = Annotated[AuthContext, Depends(require_permission(permissions.AUDIT_READ))]


@router.get("", response_model=list[AuditOut])
async def list_audit(
    db: DB,
    _: AuditRead,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    action: str | None = None,
):
    filters = [AuditLog.action == action] if action else []
    result = await db.execute(
        select(AuditLog)
        .where(*filters)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return result.scalars().all()


@router.get("/{audit_id}", response_model=AuditOut)
async def get_audit(audit_id: UUID, db: DB, _: AuditRead):
    entry = await db.get(AuditLog, audit_id)
    if entry is None:
        raise not_found("Audit entry")
    return entry
