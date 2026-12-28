from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.moderation import ModerationItem
from app.models.telegram import Publication, TelegramChat, TelegramChatSettings
from app.services.hourly import DIRECT


async def get_dashboard_summary(db: AsyncSession) -> dict:
    total_chats = await db.scalar(
        select(func.count(TelegramChat.id)).where(TelegramChat.removed_at.is_(None))
    )
    enabled_chats = await db.scalar(
        select(func.count(TelegramChat.id)).where(
            TelegramChat.removed_at.is_(None), TelegramChat.enabled.is_(True)
        )
    )
    sent = await db.scalar(select(func.count(Publication.id)).where(Publication.status == "SENT"))
    failed = await db.scalar(
        select(func.count(Publication.id)).where(Publication.status == "FAILED")
    )
    pending = await db.scalar(
        select(func.count(Publication.id)).where(
            Publication.status.in_(["PENDING", "RETRY_SCHEDULED", "SENDING"])
        )
    )
    moderation_pending = await db.scalar(
        select(func.count(ModerationItem.id)).where(
            ModerationItem.status == "PENDING",
            ~ModerationItem.chat_id.in_(
                select(TelegramChatSettings.chat_id).where(
                    TelegramChatSettings.publication_mode.in_(DIRECT)
                )
            ),
        )
    )
    return {
        "total_chats": total_chats or 0,
        "enabled_chats": enabled_chats or 0,
        "publications_sent": sent or 0,
        "publications_failed": failed or 0,
        "publications_pending": pending or 0,
        "moderation_pending": moderation_pending or 0,
        "phase": "CORE_INFRASTRUCTURE",
        "intelligence_status": "PLANNED_PHASE_2",
    }
