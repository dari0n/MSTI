from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response

from app.api.deps import DB, parse_if_match, require_permission
from app.core import permissions
from app.core.logging import get_logger
from app.schemas.common import ActionRequest, OperationOut, Page
from app.schemas.telegram import (
    BlockChatRequest,
    PublicationOut,
    TelegramChatCreate,
    TelegramChatOut,
    TelegramChatUpdate,
)
from app.services.auth import AuthContext
from app.services.chats import (
    block_chat,
    cancel_scheduled,
    create_chat,
    create_test_publication,
    get_chat,
    list_chats,
    list_publications,
    remove_chat,
    set_chat_enabled,
    update_chat,
)
from app.tasks.publications import deliver_publication_task

router = APIRouter(prefix="/telegram", tags=["Telegram"])
logger = get_logger(__name__)

TelegramRead = Annotated[AuthContext, Depends(require_permission(permissions.TELEGRAM_READ))]
TelegramWrite = Annotated[AuthContext, Depends(require_permission(permissions.TELEGRAM_WRITE))]
PublicationRead = Annotated[AuthContext, Depends(require_permission(permissions.PUBLICATION_READ))]


def chat_response(chat, response: Response | None = None) -> TelegramChatOut:
    from app.services.chats import chat_to_out

    if response is not None:
        response.headers["ETag"] = f'"{chat.version}"'
    return chat_to_out(chat)


@router.get("/chats", response_model=Page[TelegramChatOut])
async def list_chats_route(
    db: DB,
    _: TelegramRead,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    status: str | None = None,
    include_total: bool = False,
):
    return await list_chats(
        db, limit=limit, cursor=cursor, query_text=q, status=status, include_total=include_total
    )


@router.post("/chats", response_model=TelegramChatOut, status_code=201)
async def create_chat_route(
    payload: TelegramChatCreate, db: DB, context: TelegramWrite, response: Response
):
    chat = await create_chat(db, payload, context.user.id)
    return chat_response(chat, response)


@router.get("/chats/{chat_id}", response_model=TelegramChatOut)
async def get_chat_route(chat_id: UUID, db: DB, _: TelegramRead, response: Response):
    return chat_response(await get_chat(db, chat_id), response)


@router.patch("/chats/{chat_id}", response_model=TelegramChatOut)
async def update_chat_route(
    chat_id: UUID,
    payload: TelegramChatUpdate,
    db: DB,
    context: TelegramWrite,
    response: Response,
    if_match: Annotated[str | None, Header(alias="If-Match")] = None,
):
    chat = await update_chat(db, chat_id, payload, parse_if_match(if_match), context.user.id)
    return chat_response(chat, response)


@router.delete("/chats/{chat_id}", status_code=204)
async def delete_chat_route(
    chat_id: UUID,
    payload: ActionRequest,
    db: DB,
    context: TelegramWrite,
):
    await remove_chat(db, chat_id, context.user.id, payload.reason)
    return Response(status_code=204)


@router.post("/chats/{chat_id}/enable", response_model=TelegramChatOut)
async def enable_chat_route(
    chat_id: UUID, payload: ActionRequest, db: DB, context: TelegramWrite, response: Response
):
    return chat_response(
        await set_chat_enabled(db, chat_id, True, context.user.id, payload.reason), response
    )


@router.post("/chats/{chat_id}/disable", response_model=TelegramChatOut)
async def disable_chat_route(
    chat_id: UUID, payload: ActionRequest, db: DB, context: TelegramWrite, response: Response
):
    return chat_response(
        await set_chat_enabled(db, chat_id, False, context.user.id, payload.reason), response
    )


@router.post("/chats/{chat_id}/block", response_model=TelegramChatOut)
async def block_chat_route(
    chat_id: UUID, payload: BlockChatRequest, db: DB, context: TelegramWrite, response: Response
):
    chat = await block_chat(db, chat_id, payload.blocked_until, context.user.id, payload.reason)
    return chat_response(chat, response)


@router.post("/chats/{chat_id}/test", response_model=OperationOut, status_code=202)
async def test_chat_route(
    chat_id: UUID,
    db: DB,
    context: TelegramWrite,
    idempotency_key: Annotated[
        str | None, Header(alias="Idempotency-Key", min_length=8, max_length=200)
    ] = None,
):
    if not idempotency_key:
        from app.core.errors import AppError

        raise AppError(
            400,
            "IDEMPOTENCY_KEY_REQUIRED",
            "Idempotency-Key is required",
            "Provide a unique Idempotency-Key header",
        )
    operation = await create_test_publication(db, chat_id, context.user.id, idempotency_key)
    try:
        deliver_publication_task.delay(str(operation.result_ref))
    except Exception as exc:  # durable outbox remains available to the dispatcher
        logger.error("telegram.test.enqueue_failed", error=str(exc), operation_id=str(operation.id))
    return operation


@router.get("/chats/{chat_id}/publications", response_model=list[PublicationOut])
async def chat_publications_route(
    chat_id: UUID,
    db: DB,
    _: PublicationRead,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    await get_chat(db, chat_id)
    return await list_publications(db, chat_id=chat_id, limit=limit, offset=offset)


@router.get("/publications", response_model=list[PublicationOut])
async def publications_route(
    db: DB,
    _: PublicationRead,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    return await list_publications(db, limit=limit, offset=offset)


@router.post("/publications/{publication_id}/cancel")
async def cancel_scheduled_route(publication_id: UUID, db: DB, context: TelegramWrite):
    return await cancel_scheduled(db, publication_id, context.user.id)
