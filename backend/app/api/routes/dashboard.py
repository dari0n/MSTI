from typing import Annotated

from fastapi import APIRouter, Depends

from app.api.deps import DB, require_permission
from app.core import permissions
from app.services.auth import AuthContext
from app.services.dashboard import get_dashboard_summary

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary")
async def dashboard_summary(
    db: DB,
    _: Annotated[AuthContext, Depends(require_permission(permissions.DASHBOARD_READ))],
):
    return await get_dashboard_summary(db)
