from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response

from app.api.deps import DB, parse_if_match, require_permission
from app.core import permissions
from app.schemas.users import ManagedUserOut, UserListResponse, UserRoleUpdate
from app.services.auth import AuthContext
from app.services.users import list_users, managed_user_to_out, update_user_role

router = APIRouter(prefix="/users", tags=["Users"])

UserRead = Annotated[AuthContext, Depends(require_permission(permissions.USER_READ))]
UserWrite = Annotated[AuthContext, Depends(require_permission(permissions.USER_WRITE))]


@router.get("", response_model=UserListResponse)
async def list_users_route(
    db: DB,
    _: UserRead,
    q: str | None = Query(default=None, max_length=320),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    return await list_users(db, query_text=q, limit=limit, offset=offset)


@router.patch("/{user_id}/roles", response_model=ManagedUserOut)
async def update_user_role_route(
    user_id: UUID,
    payload: UserRoleUpdate,
    db: DB,
    context: UserWrite,
    response: Response,
    if_match: Annotated[str | None, Header(alias="If-Match")] = None,
):
    user = await update_user_role(
        db,
        user_id,
        role_code=payload.role,
        expected_version=parse_if_match(if_match),
        actor_user_id=context.user.id,
        reason=payload.reason,
    )
    response.headers["ETag"] = f'"{user.version}"'
    return managed_user_to_out(user)
