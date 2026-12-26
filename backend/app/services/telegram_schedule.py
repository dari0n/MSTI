from datetime import UTC, datetime, time, timedelta
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.models.system import SystemSetting
from app.models.telegram import Publication, TelegramChat, TelegramChatSettings

CLOCK = r"^([01][0-9]|2[0-3]):[0-5][0-9]$"
DIGEST = "DAILY_DIGEST"


class QuietHours(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool = False
    start: str = Field(default="23:00", pattern=CLOCK)
    end: str = Field(default="08:00", pattern=CLOCK)

    @model_validator(mode="after")
    def distinct(self):
        if self.start == self.end:
            raise ValueError("Укажите разное время начала и окончания")
        return self

    def active(self, local: datetime) -> bool:
        if not self.enabled:
            return False
        minute = local.strftime("%H:%M")
        if self.start < self.end:
            return self.start <= minute < self.end
        return minute >= self.start or minute < self.end


async def schedule(db, now):
    values = dict(
        (
            await db.execute(
                select(SystemSetting.key, SystemSetting.value).where(
                    SystemSetting.key.in_(["telegram.quiet_hours", "system.timezone"])
                )
            )
        ).all()
    )
    local = now.astimezone(ZoneInfo(values.get("system.timezone", "Europe/Amsterdam")))
    return local, QuietHours.model_validate(values.get("telegram.quiet_hours", {})).active(local)


async def queue_digests(db, local):
    """Summarize yesterday's actual deliveries once per chat and local day."""
    end = datetime.combine(local.date(), time.min, local.tzinfo)
    start = end - timedelta(days=1)
    day = start.date().isoformat()
    chats = await db.scalars(
        select(TelegramChat)
        .join(TelegramChatSettings)
        .where(
            TelegramChat.enabled.is_(True),
            TelegramChat.removed_at.is_(None),
            TelegramChatSettings.publication_mode == "AUTOMATIC",
            TelegramChatSettings.daily_at != "",
            TelegramChatSettings.daily_at <= local.strftime("%H:%M"),
            (
                TelegramChat.blocked_until.is_(None)
                | (TelegramChat.blocked_until <= local.astimezone(UTC))
            ),
        )
    )
    for chat in chats:
        key = f"daily:{chat.id}:{day}"
        if await db.scalar(select(Publication.id).where(Publication.delivery_key == key)):
            continue
        rows = await db.scalars(
            select(Publication.payload)
            .where(
                Publication.chat_id == chat.id,
                Publication.status == "SENT",
                Publication.kind == "VULNERABILITY_ALERT",
                Publication.sent_at >= start.astimezone(UTC),
                Publication.sent_at < end.astimezone(UTC),
            )
            .order_by(Publication.sent_at)
        )
        items = {
            p["subject"]: p.get("severity")
            for p in rows
            if p.get("subject") and not p.get("edit_id")
        }
        if not items:
            continue
        lines = [
            f"Дайджест за {day}",
            f"Уязвимостей в публикациях — {len(items)}",
            f"Критических — {sum(s == 'CRITICAL' for s in items.values())}",
            "",
        ]
        for subject, severity in list(items.items())[:25]:
            lines.append(f"• {subject[:100]} · {severity or 'без оценки'}")
        if len(items) > 25:
            lines.append(f"Ещё {len(items) - 25} в истории публикаций")
        try:
            async with db.begin_nested():
                db.add(
                    Publication(
                        chat_id=chat.id,
                        delivery_key=key,
                        kind=DIGEST,
                        publication_reason="Daily summary",
                        payload={
                            "text": "\n".join(lines),
                            "parse_mode": "MarkdownV2",
                            "daily_at": chat.settings.daily_at,
                        },
                    )
                )
                await db.flush()
        except IntegrityError:
            if not await db.scalar(select(Publication.id).where(Publication.delivery_key == key)):
                raise
