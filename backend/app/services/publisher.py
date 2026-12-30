import re
from datetime import timedelta
from uuid import UUID

from aiogram import Bot as Bot
from aiogram.exceptions import (
    TelegramAPIError,
    TelegramBadRequest,
    TelegramForbiddenError,
    TelegramNetworkError,
    TelegramRetryAfter,
)
from aiogram.utils.text_decorations import markdown_decoration as md_decoration
from aiogram.utils.token import TokenValidationError
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import Settings
from app.core.logging import get_logger
from app.models.base import utcnow
from app.models.intelligence import Vulnerability
from app.models.system import Operation
from app.models.telegram import Publication, PublicationHistory, TelegramChat
from app.services.chats import publishing_globally_enabled
from app.services.evidence import inactive
from app.services.hourly import HOURLY, PRIORITY, refresh_digest
from app.services.intelligence_publications import auto_first_enabled, candidates
from app.services.signals import ALERT
from app.services.telegram_schedule import DIGEST, queue_digests, schedule
from app.services.telegram_transport import delivery_bot

logger = get_logger(__name__)


def format_telegram_post(text: str) -> str:
    lines = []
    for index, line in enumerate(text.split("\n")):
        label, separator, value = line.partition(":")
        if index == 0:
            lines.append(md_decoration.bold(md_decoration.quote(line)))
        elif separator and label in {
            "Продукты",
            "Затронутые версии",
            "Официальный CVSS",
            "Описание источника",
            "Дата публикации",
            "Источники",
            "Рекомендуем",
        }:
            lines.append(md_decoration.bold(label + ":") + md_decoration.quote(value))
        elif line.startswith("🔵 "):
            lines.append(">" + md_decoration.quote(line))
        else:
            lines.append(md_decoration.quote(line))
    return "\n".join(lines)


def _redact(message: str, token: str | None) -> str:
    redacted = message
    if token:
        redacted = redacted.replace(token, "[REDACTED]")
    return redacted[:2000]


def _block_reason(db_chat: TelegramChat, globally_enabled: bool) -> str | None:
    now = utcnow()
    if not globally_enabled:
        return "Global publishing kill switch is active"
    if db_chat.removed_at is not None:
        return "Chat was removed from the whitelist"
    if not db_chat.enabled:
        return "Chat is disabled"
    blocked_until = db_chat.blocked_until
    if blocked_until is not None:
        if blocked_until.tzinfo is None:
            blocked_until = blocked_until.replace(tzinfo=now.tzinfo)
        if blocked_until > now:
            return "Chat is temporarily blocked"
    return None


async def deliver_publication(
    db: AsyncSession,
    settings: Settings,
    publication_id,
    *,
    bot=None,
) -> Publication:
    if isinstance(publication_id, str):
        publication_id = UUID(publication_id)
    result = await db.execute(
        select(Publication)
        .where(Publication.id == publication_id)
        .options(selectinload(Publication.chat))
        .execution_options(populate_existing=True)
        .with_for_update()
    )
    publication = result.scalar_one()
    now = utcnow()
    due = publication.next_attempt_at
    if publication.status not in {"PENDING", "RETRY_SCHEDULED"} or (
        due and (due if due.tzinfo else due.replace(tzinfo=now.tzinfo)) > now
    ):
        return publication
    chat = publication.chat
    globally_enabled = await publishing_globally_enabled(db)
    blocked_reason = _block_reason(chat, globally_enabled)
    live = publication.payload.get("live_cve")
    expected_mode = publication.payload.get("mode", "LIVE_CVE") if live else "AUTOMATIC"
    if publication.kind == HOURLY:
        if chat.settings.publication_mode != PRIORITY or not await auto_first_enabled(db):
            blocked_reason = "Hourly delivery disabled"
        elif not await refresh_digest(db, publication, chat.settings.edit_updates):
            blocked_reason = "All CVEs moved out of this digest"
    if publication.payload.get("event") == "score" and not chat.settings.edit_updates:
        blocked_reason = "CVSS notifications disabled"
    if live and chat.settings.publication_mode != expected_mode:
        blocked_reason = "Chat mode changed"
    if (
        publication.kind == "VULNERABILITY_ALERT"
        and publication.requested_by_user_id is None
        and publication.payload.get("automatic_first")
        and (not await auto_first_enabled(db) or chat.settings.publication_mode != expected_mode)
    ):
        blocked_reason = "Automatic publishing disabled"
    if publication.kind == ALERT and (
        not chat.settings
        or not chat.settings.signal_alerts
        or chat.settings.publication_mode != "AUTOMATIC"
    ):
        blocked_reason = "Signal alerts disabled"
    if publication.kind == DIGEST and (
        chat.settings.publication_mode != "AUTOMATIC"
        or not chat.settings.daily_at
        or chat.settings.daily_at != publication.payload["daily_at"]
    ):
        blocked_reason = "Digest disabled or changed"
    if publication.kind == "VULNERABILITY_ALERT" and publication.payload.get("vulnerability_id"):
        card = await db.get(
            Vulnerability, UUID(publication.payload["vulnerability_id"]), populate_existing=True
        )
        if not card or (card.cve and inactive(card.cve.cve_status)):
            blocked_reason = "CVE withdrawn or unavailable"
        elif card.version != publication.payload["revision"]:
            blocked_reason = "Card changed before delivery"
    if publication.payload.get("edit_id") or publication.payload.get("scheduled_at"):
        current = await db.get(
            Vulnerability, UUID(publication.payload["vulnerability_id"]), populate_existing=True
        )
        if not current or current.version != publication.payload["revision"]:
            blocked_reason = "Card changed before delivery"
        elif chat.settings.publication_mode != expected_mode or (
            publication.payload.get("edit_id") and not chat.settings.edit_updates
        ):
            blocked_reason = "Channel automation changed"
        elif not blocked_reason:
            eligible = [not review async for _, _, review in candidates(db, current, chat.id)]
            if not any(eligible):
                blocked_reason = "Channel filters changed before delivery"
    if blocked_reason:
        publication.status = "BLOCKED"
        publication.last_error = blocked_reason
        history = PublicationHistory(
            publication_id=publication.id,
            attempt_number=publication.attempt_count,
            status="BLOCKED",
            redacted_error=blocked_reason,
            created_at=utcnow(),
        )
        db.add(history)
        await _finish_operation(db, publication, "FAILED", blocked_reason)
        await db.commit()
        logger.warning(
            "telegram.publication.blocked",
            publication_id=str(publication.id),
            reason=blocked_reason,
        )
        return publication

    _, quiet = await schedule(db, utcnow())
    if quiet:
        await db.commit()
        return publication

    if publication.attempt_count >= settings.publisher_max_attempts:
        publication.status = "FAILED"
        await _finish_operation(db, publication, "FAILED", "Maximum delivery attempts exceeded")
        await db.commit()
        return publication

    # SQLite ignores FOR UPDATE. Claim the exact revision before contacting Telegram.
    claimed = await db.execute(
        update(Publication)
        .where(
            Publication.id == publication.id,
            Publication.status == publication.status,
            Publication.delivery_key == publication.delivery_key,
            Publication.attempt_count == publication.attempt_count,
            or_(Publication.next_attempt_at.is_(None), Publication.next_attempt_at <= now),
        )
        .values(status="SENDING", attempt_count=publication.attempt_count + 1)
        .returning(Publication.id)
        .execution_options(synchronize_session="fetch")
    )
    if claimed.scalar_one_or_none() is None:
        await db.refresh(publication)
        return publication
    history = PublicationHistory(
        publication_id=publication.id,
        attempt_number=publication.attempt_count,
        status="SENDING",
        created_at=utcnow(),
    )
    db.add(history)
    # A failed result commit must never put an accepted post back in the outbox.
    await db.commit()
    owned_bot = bot is None
    active_bot = bot
    try:
        if not settings.telegram_bot_token and active_bot is None:
            raise RuntimeError("MAILSEC_TELEGRAM_BOT_TOKEN is not configured")
        if active_bot is None:
            active_bot = delivery_bot(settings)
        text = publication.payload["text"]
        if (
            publication.kind == "VULNERABILITY_ALERT"
            and chat.settings.language == "ru"
            and (settings.translation_dir or publication.payload.get("brief"))
        ):
            from app.services.translation import translate_post

            if publication.payload.get("brief"):
                text = await translate_post(text, settings.translation_dir, brief=True)
                if text == publication.payload["text"] and "Описание источника:" in text:
                    text = re.sub(
                        r"Описание источника:\n🔵 [^\n]*[A-Za-z]{3,}[^\n]*",
                        "Описание доступно в первоисточнике.",
                        text,
                    )
            else:
                text = await translate_post(text, settings.translation_dir)
            if text != publication.payload["text"]:
                publication.payload = {
                    **publication.payload,
                    "text": text,
                    "translated": "Описание доступно в первоисточнике." not in text
                    or "Машинный перевод · EN → RU" in text,
                }
        # Translation can take seconds. Re-read after the SENDING commit and translation.
        if publication.kind == "VULNERABILITY_ALERT" and publication.payload.get(
            "vulnerability_id"
        ):
            latest = await db.get(
                Vulnerability, UUID(publication.payload["vulnerability_id"]), populate_existing=True
            )
            if (
                not latest
                or latest.version != publication.payload["revision"]
                or (latest.cve and inactive(latest.cve.cve_status))
            ):
                history.status = publication.status = "BLOCKED"
                history.redacted_error = publication.last_error = "Card changed during delivery"
                await _finish_operation(db, publication, "FAILED", publication.last_error)
                await db.commit()
                return publication
        options = {}
        if ".onion" in text.lower():
            options["disable_web_page_preview"] = True
        if publication.payload.get("parse_mode") == "MarkdownV2":
            text = format_telegram_post(text)
            if publication.kind == HOURLY:
                text = re.sub(
                    r"CVE\\-\d{4}\\-\d{4,}",
                    lambda match: (
                        "["
                        + match[0]
                        + "](https://www.cve.org/CVERecord?id="
                        + match[0].replace("\\", "")
                        + ")"
                    ),
                    text,
                )
                options["disable_web_page_preview"] = True
            options["parse_mode"] = "MarkdownV2"
        if edit_id := publication.payload.get("edit_id"):
            message = await active_bot.edit_message_text(
                chat_id=chat.telegram_chat_id, message_id=edit_id, text=text, **options
            )
        else:
            message = await active_bot.send_message(
                chat_id=chat.telegram_chat_id, text=text, **options
            )
    except TelegramRetryAfter as exc:
        publication.status = "RETRY_SCHEDULED"
        publication.next_attempt_at = utcnow() + timedelta(seconds=exc.retry_after)
        publication.last_error = _redact(str(exc), settings.telegram_bot_token)
        history.status = "RETRY_SCHEDULED"
        history.telegram_error_code = exc.error_code if hasattr(exc, "error_code") else 429
        history.redacted_error = publication.last_error
        await db.commit()
    except (TelegramBadRequest, TelegramForbiddenError, TokenValidationError) as exc:
        publication.status = "FAILED"
        publication.last_error = _redact(str(exc), settings.telegram_bot_token)
        history.status = "FAILED"
        history.telegram_error_code = getattr(exc, "error_code", None)
        history.redacted_error = publication.last_error
        await _finish_operation(db, publication, "FAILED", publication.last_error)
        await db.commit()
    except (TelegramNetworkError, TelegramAPIError, RuntimeError) as exc:
        if isinstance(exc, TelegramNetworkError) and (
            isinstance(getattr(exc, "original", None), TimeoutError)
            or "timeout" in str(exc).lower()
        ):
            publication.status = history.status = "UNKNOWN"
            publication.last_error = history.redacted_error = (
                "Telegram не ответил вовремя. Проверьте канал. Автоповтор отключён."
            )
            await _finish_operation(db, publication, "FAILED", publication.last_error)
            await db.commit()
            return publication
        is_config_error = isinstance(exc, RuntimeError)
        publication.status = "FAILED" if is_config_error else "RETRY_SCHEDULED"
        publication.last_error = _redact(str(exc), settings.telegram_bot_token)
        if not is_config_error:
            delay = min(300, 2**publication.attempt_count)
            publication.next_attempt_at = utcnow() + timedelta(seconds=delay)
        history.status = publication.status
        history.telegram_error_code = getattr(exc, "error_code", None)
        history.redacted_error = publication.last_error
        await _finish_operation(
            db, publication, "FAILED" if is_config_error else "RUNNING", publication.last_error
        )
        await db.commit()
        logger.error(
            "telegram.publication.failed",
            publication_id=str(publication.id),
            error=publication.last_error,
        )
    else:
        publication.status = "SENT"
        publication.telegram_message_id = edit_id or message.message_id
        publication.sent_at = utcnow()
        publication.last_error = None
        history.status = "SENT"
        history.response_metadata = {"message_id": publication.telegram_message_id}
        await _finish_operation(db, publication, "SUCCEEDED", None)
        await db.commit()
        logger.info(
            "telegram.publication.sent", publication_id=str(publication.id), chat_id=str(chat.id)
        )
    finally:
        if owned_bot and active_bot is not None:
            await active_bot.session.close()
    return publication


async def _finish_operation(
    db: AsyncSession, publication: Publication, status: str, error: str | None
) -> None:
    operation = await db.scalar(
        select(Operation).where(
            Operation.kind == "telegram.test", Operation.result_ref == str(publication.id)
        )
    )
    if operation:
        operation.status = status
        operation.progress = 100 if status in {"SUCCEEDED", "FAILED"} else 50
        operation.error = error


async def dispatch_pending(db: AsyncSession, settings: Settings) -> int:
    now = utcnow()
    # A crashed worker may have sent the message. Never retry that attempt blindly.
    stale = (
        await db.scalars(
            select(Publication)
            .where(
                Publication.status == "SENDING",
                Publication.updated_at < now - timedelta(minutes=15),
            )
            .limit(settings.publisher_batch_size)
            .with_for_update(skip_locked=True)
        )
    ).all()
    for item in stale:
        item.status = "UNKNOWN"
        item.last_error = "Результат отправки неизвестен. Проверьте канал. Автоповтор отключён."
        await db.execute(
            update(PublicationHistory)
            .where(
                PublicationHistory.publication_id == item.id,
                PublicationHistory.attempt_number == item.attempt_count,
                PublicationHistory.status == "SENDING",
            )
            .values(status="UNKNOWN", redacted_error=item.last_error)
        )
        await _finish_operation(db, item, "FAILED", item.last_error)
    if stale:
        await db.commit()
    local, quiet = await schedule(db, now)
    enabled = await publishing_globally_enabled(db)
    if enabled:
        await queue_digests(db, local)
        await db.commit()
        if quiet:
            return 0
    result = await db.execute(
        select(Publication.id)
        .where(
            Publication.status.in_(["PENDING", "RETRY_SCHEDULED"]),
            or_(Publication.next_attempt_at.is_(None), Publication.next_attempt_at <= now),
        )
        .order_by(Publication.created_at)
        .limit(settings.publisher_batch_size)
    )
    publication_ids = list(result.scalars().all())
    for publication_id in publication_ids:
        await deliver_publication(db, settings, publication_id)
    return len(publication_ids)
