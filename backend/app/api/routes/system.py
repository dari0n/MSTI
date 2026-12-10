from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import text

from app.api.deps import DB, require_permission
from app.core import permissions
from app.core.errors import not_found
from app.models.system import Operation
from app.schemas.common import OperationOut
from app.services.auth import AuthContext

router = APIRouter(tags=["System"])


@router.get("/health/live", include_in_schema=False)
async def live():
    return {"status": "ok"}


@router.get("/health/ready", include_in_schema=False)
async def ready(db: DB):
    await db.execute(text("SELECT 1"))
    return {"status": "ready", "database": "ok"}


@router.get("/operations/{operation_id}", response_model=OperationOut)
async def get_operation(
    operation_id: UUID,
    db: DB,
    _: Annotated[AuthContext, Depends(require_permission(permissions.DASHBOARD_READ))],
):
    operation = await db.get(Operation, operation_id)
    if operation is None:
        raise not_found("Operation")
    return operation
