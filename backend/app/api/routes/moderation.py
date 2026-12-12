from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response

from app.api.deps import DB, parse_if_match, require_permission
from app.core import permissions
from app.core.logging import get_logger
from app.schemas.common import ActionRequest, Page
from app.schemas.moderation import ModerationDetailOut, ModerationItemOut
from app.services.auth import AuthContext
from app.services.moderation import (
    approve_moderation_item,
    get_moderation_item,
    list_moderation_items,
    moderation_to_out,
    reject_moderation_item,
)
from app.tasks.publications import deliver_publication_task

router = APIRouter(prefix="/moderation", tags=["Moderation"])
logger = get_logger(__name__)

ModerationRead = Annotated[AuthContext, Depends(require_permission(permissions.MODERATION_READ))]
ModerationApprove = Annotated[
    AuthContext, Depends(require_permission(permissions.MODERATION_APPROVE))
]


@router.get("", response_model=Page[ModerationItemOut])
async def moderation_list_route(
    db: DB,
    _: ModerationRead,
    status: str | None = Query(default="PENDING"),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    return await list_moderation_items(db, status=status, query_text=q, limit=limit, offset=offset)


@router.get("/{item_id}", response_model=ModerationDetailOut)
async def moderation_detail_route(item_id: UUID, db: DB, _: ModerationRead, response: Response):
    item = await get_moderation_item(db, item_id)
    response.headers["ETag"] = f'"{item.version}"'
    return moderation_to_out(item, include_history=True)


@router.post("/{item_id}/approve", response_model=ModerationItemOut)
async def moderation_approve_route(
    item_id: UUID,
    payload: ActionRequest,
    db: DB,
    context: ModerationApprove,
    response: Response,
    if_match: Annotated[str | None, Header(alias="If-Match")] = None,
):
    item = await approve_moderation_item(
        db, item_id, parse_if_match(if_match), context.user.id, payload.reason
    )
    try:
        deliver_publication_task.delay(str(item.publication_id))
    except Exception as exc:  # durable outbox remains available to the dispatcher
        logger.error("moderation.approve.enqueue_failed", error=str(exc), item_id=str(item_id))
    response.headers["ETag"] = f'"{item.version}"'
    return moderation_to_out(item)


@router.post("/{item_id}/reject", response_model=ModerationItemOut)
async def moderation_reject_route(
    item_id: UUID,
    payload: ActionRequest,
    db: DB,
    context: ModerationApprove,
    response: Response,
    if_match: Annotated[str | None, Header(alias="If-Match")] = None,
):
    item = await reject_moderation_item(
        db, item_id, parse_if_match(if_match), context.user.id, payload.reason
    )
    response.headers["ETag"] = f'"{item.version}"'
    return moderation_to_out(item)
