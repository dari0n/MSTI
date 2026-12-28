from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.errors import AppError, conflict, not_found
from app.models.base import utcnow
from app.models.moderation import ModerationHistory, ModerationItem
from app.models.telegram import Publication, TelegramChat, TelegramChatSettings
from app.schemas.common import Page
from app.schemas.moderation import (
    ModerationDetailOut,
    ModerationHistoryOut,
    ModerationItemOut,
)
from app.schemas.telegram import VendorProductIn
from app.services.audit import add_audit
from app.services.categories import matches_category_filter
from app.services.chats import (
    assert_chat_can_receive,
    get_chat,
    matches_vendor_product_filter,
)
from app.services.hourly import DIRECT

MODERATION_STATUSES = {"PENDING", "APPROVED", "REJECTED", "ARCHIVED"}


def moderation_to_out(item: ModerationItem, *, include_history: bool = False):
    payload = item.payload or {}
    archived = item.status == "PENDING" and item.chat.settings.publication_mode in DIRECT
    values = {
        "id": item.id,
        "chat_id": item.chat_id,
        "chat_title": item.chat.title,
        "telegram_chat_id": item.chat.telegram_chat_id,
        "vulnerability_id": item.vulnerability_id,
        "vulnerability_revision": item.vulnerability_revision,
        "kind": item.kind,
        "subject": item.subject,
        "title": item.title,
        "severity": item.severity,
        "reason_code": item.reason_code,
        "matched_products": [
            VendorProductIn.model_validate(product)
            for product in payload.get("matched_products") or []
        ],
        "text": str(payload.get("text") or ""),
        "status": "ARCHIVED" if archived else item.status,
        "resource_version": item.version,
        "decided_by_user_id": item.decided_by_user_id,
        "decision_reason": item.decision_reason,
        "decided_at": item.decided_at,
        "publication_id": item.publication_id,
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }
    if include_history:
        return ModerationDetailOut(
            **values,
            history=[
                ModerationHistoryOut(
                    id=entry.id,
                    action=entry.action,
                    actor_user_id=entry.actor_user_id,
                    reason=entry.reason,
                    created_at=entry.created_at,
                )
                for entry in item.history
            ],
        )
    return ModerationItemOut(**values)


async def list_moderation_items(
    db: AsyncSession,
    *,
    status: str | None,
    query_text: str | None,
    limit: int,
    offset: int,
) -> Page[ModerationItemOut]:
    if status is not None and status not in MODERATION_STATUSES:
        raise AppError(
            400,
            "INVALID_STATUS",
            "Invalid moderation status",
            "Use PENDING, ARCHIVED, APPROVED or REJECTED",
        )
    filters = []
    if status in {"PENDING", "ARCHIVED"}:
        direct = TelegramChat.settings.has(TelegramChatSettings.publication_mode.in_(DIRECT))
        filters.extend(
            [ModerationItem.status == "PENDING", direct if status == "ARCHIVED" else ~direct]
        )
    elif status is not None:
        filters.append(ModerationItem.status == status)
    if query_text and query_text.strip():
        term = query_text.strip()
        filters.append(
            or_(
                ModerationItem.subject.icontains(term, autoescape=True),
                ModerationItem.title.icontains(term, autoescape=True),
                TelegramChat.title.icontains(term, autoescape=True),
            )
        )
    query = (
        select(ModerationItem)
        .join(TelegramChat, TelegramChat.id == ModerationItem.chat_id)
        .where(*filters)
        .options(selectinload(ModerationItem.chat))
        .order_by(ModerationItem.created_at.desc(), ModerationItem.id.desc())
        .limit(limit)
        .offset(offset)
    )
    items = list((await db.scalars(query)).all())
    total = await db.scalar(
        select(func.count(ModerationItem.id))
        .join(TelegramChat, TelegramChat.id == ModerationItem.chat_id)
        .where(*filters)
    )
    return Page(
        items=[moderation_to_out(item) for item in items],
        next_cursor=None,
        total=total or 0,
    )


async def get_moderation_item(db: AsyncSession, item_id: UUID) -> ModerationItem:
    result = await db.execute(
        select(ModerationItem)
        .where(ModerationItem.id == item_id)
        .options(
            selectinload(ModerationItem.chat),
            selectinload(ModerationItem.history),
        )
    )
    item = result.scalar_one_or_none()
    if item is None:
        raise not_found("Moderation item")
    return item


async def _pending_item_for_update(
    db: AsyncSession, item_id: UUID, expected_version: int
) -> ModerationItem:
    result = await db.execute(
        select(ModerationItem)
        .where(ModerationItem.id == item_id)
        .options(selectinload(ModerationItem.chat))
        .with_for_update()
    )
    item = result.scalar_one_or_none()
    if item is None:
        raise not_found("Moderation item")
    if item.version != expected_version:
        raise conflict("VERSION_CONFLICT", "The moderation item was changed by another user")
    if item.status != "PENDING":
        raise conflict("MODERATION_ALREADY_DECIDED", "This moderation item was already decided")
    return item


def _assert_current_filters(item: ModerationItem, chat: TelegramChat) -> None:
    settings = chat.settings
    if not matches_category_filter(
        [str(value) for value in item.payload.get("categories") or []], settings.category_filter
    ):
        raise conflict(
            "MODERATION_FILTERS_CHANGED", "The alert no longer matches the chat category filter"
        )
    severity = item.severity
    if severity is not None and severity not in settings.severity_filter:
        raise conflict(
            "MODERATION_FILTERS_CHANGED", "The alert severity is no longer allowed by the chat"
        )
    filters = settings.vendor_product_filter
    matched_products = item.payload.get("matched_products") or []
    if filters and not any(
        matches_vendor_product_filter(
            str(product.get("vendor") or ""), str(product.get("product") or ""), filters
        )
        for product in matched_products
    ):
        raise conflict(
            "MODERATION_FILTERS_CHANGED", "The alert no longer matches the chat product filter"
        )


async def approve_moderation_item(
    db: AsyncSession,
    item_id: UUID,
    expected_version: int,
    actor_user_id: UUID,
    reason: str,
) -> ModerationItem:
    item = await _pending_item_for_update(db, item_id, expected_version)
    chat = await get_chat(db, item.chat_id, for_update=True)
    await assert_chat_can_receive(db, chat)
    if chat.settings.publication_mode in DIRECT:
        raise conflict(
            "CHAT_CHANGED", "Чат перешёл на прямую отправку. Откройте актуальную карточку."
        )
    _assert_current_filters(item, chat)
    delivery_key = (
        f"intelligence:{chat.id}:{item.vulnerability_id}:{item.vulnerability_revision}:{item.kind}"
    )
    publication = await db.scalar(
        select(Publication).where(Publication.delivery_key == delivery_key)
    )
    if publication is None:
        publication = Publication(
            chat_id=chat.id,
            delivery_key=delivery_key,
            kind=item.kind,
            payload=dict(item.payload),
            status="PENDING",
            publication_reason=(
                f"Approved intelligence alert for revision {item.vulnerability_revision}"
            ),
            requested_by_user_id=actor_user_id,
            attempt_count=0,
        )
        db.add(publication)
        try:
            async with db.begin_nested():
                await db.flush()
        except IntegrityError as exc:
            raise conflict(
                "PUBLICATION_ALREADY_EXISTS", "The approved alert already exists in the outbox"
            ) from exc
    item.status = "APPROVED"
    item.decided_by_user_id = actor_user_id
    item.decision_reason = reason
    item.decided_at = utcnow()
    item.publication_id = publication.id
    item.version += 1
    db.add(
        ModerationHistory(
            item_id=item.id,
            action="APPROVE",
            actor_user_id=actor_user_id,
            reason=reason,
        )
    )
    await add_audit(
        db,
        actor_user_id=actor_user_id,
        action="moderation.approve",
        target_type="moderation_item",
        target_id=str(item.id),
        before={"status": "PENDING"},
        after={
            "status": "APPROVED",
            "publication_id": str(publication.id),
            "delivery_key": delivery_key,
        },
        reason=reason,
    )
    await db.commit()
    return item


async def reject_moderation_item(
    db: AsyncSession,
    item_id: UUID,
    expected_version: int,
    actor_user_id: UUID,
    reason: str,
) -> ModerationItem:
    item = await _pending_item_for_update(db, item_id, expected_version)
    item.status = "REJECTED"
    item.decided_by_user_id = actor_user_id
    item.decision_reason = reason
    item.decided_at = utcnow()
    item.version += 1
    db.add(
        ModerationHistory(
            item_id=item.id,
            action="REJECT",
            actor_user_id=actor_user_id,
            reason=reason,
        )
    )
    await add_audit(
        db,
        actor_user_id=actor_user_id,
        action="moderation.reject",
        target_type="moderation_item",
        target_id=str(item.id),
        before={"status": "PENDING"},
        after={"status": "REJECTED"},
        reason=reason,
    )
    await db.commit()
    return item
