import base64
import hashlib
import json
from datetime import datetime
from uuid import UUID

from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.errors import AppError, conflict, not_found
from app.models.base import utcnow
from app.models.system import Operation, SystemSetting
from app.models.telegram import Publication, TelegramChat, TelegramChatSettings
from app.schemas.common import Page
from app.schemas.telegram import (
    ChatSettingsIn,
    ChatSettingsOut,
    PublicationOut,
    TelegramChatCreate,
    TelegramChatOut,
    TelegramChatUpdate,
)
from app.services.audit import add_audit


def chat_to_out(chat: TelegramChat) -> TelegramChatOut:
    settings = chat.settings
    return TelegramChatOut(
        id=chat.id,
        telegram_chat_id=chat.telegram_chat_id,
        title=chat.title,
        description=chat.description,
        enabled=chat.enabled,
        blocked_until=chat.blocked_until,
        removed_at=chat.removed_at,
        resource_version=chat.version,
        settings=ChatSettingsOut(
            language=settings.language,
            severity=settings.severity_filter,
            categories=settings.category_filter,
            vendor_products=settings.vendor_product_filter,
            asset_relevance=settings.asset_relevance_filter,
            exploit_intelligence=settings.exploit_filter,
            weekly_digest=settings.weekly_digest_settings,
            daily_at=settings.daily_at or "",
            signal_alerts=bool(settings.signal_alerts),
            edit_updates=bool(settings.edit_updates),
            post_template=settings.post_template or "",
            publication_mode=settings.publication_mode,
            publication_frequency_seconds=settings.publication_frequency_seconds,
        ),
        created_at=chat.created_at,
        updated_at=chat.updated_at,
    )


def chat_snapshot(chat: TelegramChat) -> dict:
    return chat_to_out(chat).model_dump(mode="json")


def _encode_cursor(created_at: datetime, item_id) -> str:
    value = json.dumps([created_at.isoformat(), str(item_id)]).encode("utf-8")
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str) -> tuple[datetime, UUID]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        created_at, item_id = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        return datetime.fromisoformat(created_at), UUID(str(item_id))
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise AppError(400, "INVALID_CURSOR", "Invalid cursor", "Cursor cannot be decoded") from exc


async def get_chat(db: AsyncSession, chat_id, *, for_update: bool = False) -> TelegramChat:
    query = (
        select(TelegramChat)
        .where(TelegramChat.id == chat_id)
        .options(selectinload(TelegramChat.settings))
    )
    if for_update:
        query = query.with_for_update()
    result = await db.execute(query)
    chat = result.scalar_one_or_none()
    if chat is None or chat.removed_at is not None:
        raise not_found("Telegram chat")
    return chat


async def create_chat(db: AsyncSession, payload: TelegramChatCreate, actor_user_id) -> TelegramChat:
    chat = TelegramChat(
        telegram_chat_id=payload.telegram_chat_id,
        title=payload.title.strip(),
        description=payload.description,
        enabled=False,
    )
    chat.settings = TelegramChatSettings()
    db.add(chat)
    try:
        await db.flush()
        await add_audit(
            db,
            actor_user_id=actor_user_id,
            action="telegram.chat.create",
            target_type="telegram_chat",
            target_id=str(chat.id),
            after=chat_snapshot(chat),
        )
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise conflict(
            "CHAT_ALREADY_EXISTS", "This Telegram Chat ID is already registered"
        ) from exc
    return await get_chat(db, chat.id)


async def list_chats(
    db: AsyncSession,
    *,
    limit: int,
    cursor: str | None,
    query_text: str | None,
    status: str | None,
    include_total: bool,
) -> Page[TelegramChatOut]:
    filters = [TelegramChat.removed_at.is_(None)]
    if query_text:
        term = query_text.strip()
        filters.append(
            or_(
                TelegramChat.title.icontains(term, autoescape=True),
                cast(TelegramChat.telegram_chat_id, String).icontains(term, autoescape=True),
            )
        )
    if status == "ENABLED":
        filters.append(TelegramChat.enabled.is_(True))
    elif status == "DISABLED":
        filters.append(TelegramChat.enabled.is_(False))
    elif status:
        raise AppError(400, "INVALID_STATUS", "Invalid status", "Use ENABLED or DISABLED")
    if cursor:
        created_at, item_id = _decode_cursor(cursor)
        cursor_filters = [
            or_(
                TelegramChat.created_at < created_at,
                (TelegramChat.created_at == created_at) & (TelegramChat.id < item_id),
            )
        ]
    else:
        cursor_filters = []
    result = await db.execute(
        select(TelegramChat)
        .where(*filters, *cursor_filters)
        .options(selectinload(TelegramChat.settings))
        .order_by(TelegramChat.created_at.desc(), TelegramChat.id.desc())
        .limit(limit + 1)
    )
    chats = list(result.scalars().all())
    has_more = len(chats) > limit
    chats = chats[:limit]
    total = None
    if include_total:
        total = await db.scalar(select(func.count(TelegramChat.id)).where(*filters))
    next_cursor = _encode_cursor(chats[-1].created_at, chats[-1].id) if has_more and chats else None
    return Page(items=[chat_to_out(chat) for chat in chats], next_cursor=next_cursor, total=total)


def _apply_settings(settings: TelegramChatSettings, payload: ChatSettingsIn) -> None:
    settings.language = payload.language
    settings.severity_filter = payload.severity
    settings.category_filter = payload.categories
    settings.vendor_product_filter = [item.model_dump() for item in payload.vendor_products]
    settings.asset_relevance_filter = payload.asset_relevance
    settings.exploit_filter = payload.exploit_intelligence
    settings.weekly_digest_settings = payload.weekly_digest
    if "daily_at" in payload.model_fields_set:
        settings.daily_at = payload.daily_at
    if "signal_alerts" in payload.model_fields_set:
        settings.signal_alerts = payload.signal_alerts
    if "edit_updates" in payload.model_fields_set:
        settings.edit_updates = payload.edit_updates
    if "post_template" in payload.model_fields_set:
        settings.post_template = payload.post_template
    settings.publication_mode = payload.publication_mode
    settings.publication_frequency_seconds = payload.publication_frequency_seconds


async def update_chat(
    db: AsyncSession,
    chat_id,
    payload: TelegramChatUpdate,
    expected_version: int,
    actor_user_id,
) -> TelegramChat:
    chat = await get_chat(db, chat_id, for_update=True)
    if chat.version != expected_version:
        raise conflict("VERSION_CONFLICT", "The chat was changed by another user")
    before = chat_snapshot(chat)
    values = payload.model_dump(exclude_unset=True)
    if "title" in values:
        chat.title = payload.title.strip()  # type: ignore[union-attr]
    if "description" in values:
        chat.description = payload.description
    if payload.settings is not None:
        _apply_settings(chat.settings, payload.settings)
    chat.version += 1
    await add_audit(
        db,
        actor_user_id=actor_user_id,
        action="telegram.chat.update",
        target_type="telegram_chat",
        target_id=str(chat.id),
        before=before,
        after=chat_snapshot(chat),
    )
    await db.commit()
    return await get_chat(db, chat.id)


async def set_chat_enabled(
    db: AsyncSession, chat_id, enabled: bool, actor_user_id, reason: str
) -> TelegramChat:
    chat = await get_chat(db, chat_id, for_update=True)
    before = chat_snapshot(chat)
    chat.enabled = enabled
    chat.version += 1
    await add_audit(
        db,
        actor_user_id=actor_user_id,
        action="telegram.chat.enable" if enabled else "telegram.chat.disable",
        target_type="telegram_chat",
        target_id=str(chat.id),
        before=before,
        after=chat_snapshot(chat),
        reason=reason,
    )
    await db.commit()
    return await get_chat(db, chat.id)


async def block_chat(
    db: AsyncSession, chat_id, blocked_until: datetime, actor_user_id, reason: str
) -> TelegramChat:
    if blocked_until <= utcnow():
        raise AppError(
            422, "INVALID_BLOCK_TIME", "Invalid block time", "blocked_until must be in the future"
        )
    chat = await get_chat(db, chat_id, for_update=True)
    before = chat_snapshot(chat)
    chat.blocked_until = blocked_until
    chat.version += 1
    await add_audit(
        db,
        actor_user_id=actor_user_id,
        action="telegram.chat.block",
        target_type="telegram_chat",
        target_id=str(chat.id),
        before=before,
        after=chat_snapshot(chat),
        reason=reason,
    )
    await db.commit()
    return await get_chat(db, chat.id)


async def remove_chat(db: AsyncSession, chat_id, actor_user_id, reason: str) -> None:
    chat = await get_chat(db, chat_id, for_update=True)
    before = chat_snapshot(chat)
    chat.enabled = False
    chat.removed_at = utcnow()
    chat.version += 1
    await add_audit(
        db,
        actor_user_id=actor_user_id,
        action="telegram.chat.remove",
        target_type="telegram_chat",
        target_id=str(chat.id),
        before=before,
        after={"removed_at": chat.removed_at.isoformat(), "enabled": False},
        reason=reason,
    )
    await db.commit()


def matches_vendor_product_filter(vendor: str, product: str, filters: list[dict]) -> bool:
    if not filters:
        return True
    normalized_vendor = vendor.strip().casefold()
    normalized_product = product.strip().casefold()
    for item in filters:
        expected_vendor = str(item.get("vendor") or "").strip().casefold()
        expected_product = str(item.get("product") or "").strip().casefold()
        if not expected_vendor and not expected_product:
            continue
        if expected_vendor and normalized_vendor != expected_vendor:
            continue
        if expected_product and normalized_product != expected_product:
            continue
        return True
    return False


async def publishing_globally_enabled(db: AsyncSession) -> bool:
    setting = await db.scalar(
        select(SystemSetting).where(SystemSetting.key == "telegram.publishing_enabled")
    )
    return True if setting is None else bool(setting.value)


async def assert_chat_can_receive(db: AsyncSession, chat: TelegramChat) -> None:
    if not await publishing_globally_enabled(db):
        raise AppError(
            503,
            "PUBLISHING_DISABLED",
            "Publishing is disabled",
            "The global publishing kill switch is active",
        )
    if chat.removed_at is not None or not chat.enabled:
        raise forbidden_chat("Chat is not enabled in the whitelist")
    if chat.blocked_until is not None:
        now = utcnow()
        if chat.blocked_until.tzinfo is None:
            now = now.replace(tzinfo=None)
        if chat.blocked_until > now:
            raise forbidden_chat("Chat is temporarily blocked")


def forbidden_chat(detail: str) -> AppError:
    return AppError(403, "CHAT_NOT_ALLOWED", "Chat is not allowed", detail)


async def create_test_publication(
    db: AsyncSession,
    chat_id,
    actor_user_id,
    idempotency_key: str,
) -> Operation:
    chat = await get_chat(db, chat_id)
    await assert_chat_can_receive(db, chat)
    key_hash = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
    delivery_key = f"test:{actor_user_id}:{key_hash}"
    existing = await db.scalar(select(Publication).where(Publication.delivery_key == delivery_key))
    if existing:
        operation = await db.scalar(
            select(Operation).where(
                Operation.kind == "telegram.test", Operation.result_ref == str(existing.id)
            )
        )
        if operation:
            return operation
        raise conflict("OPERATION_MISSING", "Publication exists without its test operation")
    operation = Operation(
        kind="telegram.test", status="QUEUED", requested_by_user_id=actor_user_id, progress=0
    )
    db.add(operation)
    await db.flush()
    publication = Publication(
        chat_id=chat.id,
        delivery_key=delivery_key,
        kind="TEST_MESSAGE",
        payload={
            "text": (
                "MailSec Intelligence\n\n"
                "Тестовое сообщение подтверждает настройку разрешённого чата. "
                "Новостные публикации управляются через Web UI."
            )
        },
        status="PENDING",
        publication_reason="Administrator initiated connectivity test",
        requested_by_user_id=actor_user_id,
        attempt_count=0,
    )
    db.add(publication)
    await db.flush()
    operation.result_ref = str(publication.id)
    await add_audit(
        db,
        actor_user_id=actor_user_id,
        action="telegram.test.enqueue",
        target_type="telegram_publication",
        target_id=str(publication.id),
        after={"chat_id": str(chat.id), "operation_id": str(operation.id)},
    )
    await db.commit()
    return operation


async def list_publications(
    db: AsyncSession, *, chat_id=None, limit: int = 50, offset: int = 0
) -> list[PublicationOut]:
    filters = []
    if chat_id:
        filters.append(Publication.chat_id == chat_id)
    result = await db.execute(
        select(Publication)
        .where(*filters)
        .order_by(Publication.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    output = []
    for item in result.scalars().all():
        publication = PublicationOut.model_validate(item)
        if (
            chat_id
            and item.kind == "CVE_HOURLY"
            and item.status in {"PENDING", "RETRY_SCHEDULED"}
            and item.payload.get("entries")
        ):
            publication.hourly_preview = item.payload.get("text")
        publication.scheduled = bool(item.payload.get("scheduled_at"))
        publication.edited = bool(item.payload.get("edit_id"))
        publication.subject = str(item.payload.get("subject") or "") or None
        output.append(publication)
    return output


async def cancel_scheduled(db, publication_id, actor):
    item = await db.scalar(
        select(Publication).where(Publication.id == publication_id).with_for_update()
    )
    if not item:
        raise not_found("Publication")
    if item.status != "PENDING" or not item.payload.get("scheduled_at"):
        raise conflict("NOT_SCHEDULED", "Отправка уже началась или пост не запланирован.")
    item.status = "CANCELLED"
    # Preserve the history while allowing a replacement for the same revision.
    item.delivery_key = f"cancelled:{item.id}"
    await add_audit(
        db,
        actor_user_id=actor,
        action="telegram.schedule.cancel",
        target_type="telegram_publication",
        target_id=str(item.id),
    )
    await db.commit()
    return {"status": item.status}
