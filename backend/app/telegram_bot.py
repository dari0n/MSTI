import asyncio
import hmac
import logging
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime

from aiogram import Bot
from aiogram.types import Update
from fastapi import FastAPI, Header, Request
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.core.config import Settings, get_settings
from app.core.database import build_engine, build_sessionmaker
from app.core.errors import AppError
from app.core.logging import configure_logging
from app.main import problem_response
from app.models.auth import Role, TelegramUserLink, User
from app.models.telegram import TelegramChat, TelegramChatSettings
from app.services.audit import add_audit

HELP_TEXT = (
    "MailSec Intelligence\n\n"
    "Доступные команды: /start, /help, /status.\n"
    "В личном чате после привязки: /latest, /cve CVE-2026-12345, /sources, /auto."
)


async def linked(db, sender):
    return await db.scalar(
        select(TelegramUserLink)
        .where(TelegramUserLink.telegram_user_id == sender)
        .options(
            selectinload(TelegramUserLink.user)
            .selectinload(User.roles)
            .selectinload(Role.permissions)
        )
    )


async def personal(bot, db, message, command):
    from app.models.intelligence import Source, Vulnerability
    from app.services.chats import publishing_globally_enabled
    from app.services.intelligence_publications import auto_first_enabled

    sender = message.chat.id
    if not message.from_user or message.from_user.id != sender or message.from_user.is_bot:
        return
    link = await linked(db, sender)
    if not link or not link.user.is_active:
        return
    permissions = {p.code for role in link.user.roles for p in role.permissions}
    needed = {
        "/latest": "vulnerability:read",
        "/cve": "vulnerability:read",
        "/sources": "source:read",
        "/auto": "settings:read",
    }.get(command, "dashboard:read")
    if needed not in permissions:
        await bot.send_message(sender, "Недостаточно прав.")
        return
    if command == "/auto":
        auto = await auto_first_enabled(db)
        enabled = await publishing_globally_enabled(db)
        text = (
            f"Автопубликация {'вкл' if auto else 'выкл'} · отправка {'вкл' if enabled else 'выкл'}"
        )
    elif command == "/sources":
        rows = await db.scalars(select(Source).order_by(Source.type))
        text = (
            "\n".join(
                f"{s.type} · {getattr(s.health, 'status', '—') if s.enabled else 'OFF'}"
                for s in rows
            )
            or "Нет источников"
        )
    elif command in ("/latest", "/cve"):
        query = (
            select(Vulnerability)
            .where(Vulnerability.record_type == "CVE")
            .order_by(Vulnerability.first_seen_at.desc())
        )
        if command == "/cve":
            query = query.where(
                Vulnerability.normalization_key == message.text.partition(" ")[2].strip().upper()
            )
        cards = await db.scalars(query.limit(5))
        text = (
            "\n".join(
                f"{v.normalization_key} · CVSS "
                f"{v.cve.cvss_score if v.cve.cvss_score is not None else '—'}"
                f" · {v.cve.cve_status or '—'}"
                for v in cards
            )
            or "Записей нет. Пример: /cve CVE-2026-12345"
        )
    elif command == "/status":
        text = "MSTI · база данных доступна. /sources — состояние сбора."
    else:
        text = HELP_TEXT
    await add_audit(
        db,
        actor_user_id=link.user.id,
        actor_type="TELEGRAM",
        action="telegram.command." + command[1:],
        target_type="user",
        target_id=str(link.user.id),
    )
    await db.commit()
    await bot.send_message(sender, text)


async def poll(bot, handle):
    offset = None
    started = datetime.now(UTC).replace(microsecond=0)
    while True:
        try:
            updates = await bot.get_updates(offset=offset, timeout=25, allowed_updates=["message"])
            for update in updates:
                offset = update.update_id + 1
                if (
                    update.message
                    and update.message.date >= started
                    and update.message.chat.type == "private"
                ):
                    await handle(update)
        except Exception as exc:
            logging.getLogger(__name__).warning("Telegram polling failed: %s", type(exc).__name__)
            await asyncio.sleep(10)


async def sync_chat_membership(db, chat_id: int, title: str | None, status: str) -> None:
    chat = await db.scalar(select(TelegramChat).where(TelegramChat.telegram_chat_id == chat_id))
    normalized_title = title or f"Telegram chat {chat_id}"
    if status in {"member", "administrator"}:
        if chat is not None:
            return
        chat = TelegramChat(
            telegram_chat_id=chat_id,
            title=normalized_title,
            description="Discovered automatically when the bot was added",
            enabled=False,
        )
        chat.settings = TelegramChatSettings()
        db.add(chat)
        await db.flush()
        await add_audit(
            db,
            actor_user_id=None,
            actor_type="TELEGRAM",
            action="telegram.chat.discover",
            target_type="telegram_chat",
            target_id=str(chat.id),
            after={"telegram_chat_id": chat_id, "title": normalized_title, "enabled": False},
            reason="Bot added to chat",
        )
        await db.commit()
        return
    if (
        status in {"left", "kicked"}
        and chat is not None
        and chat.removed_at is None
        and chat.enabled
    ):
        chat.enabled = False
        chat.version += 1
        await add_audit(
            db,
            actor_user_id=None,
            actor_type="TELEGRAM",
            action="telegram.chat.auto_disable",
            target_type="telegram_chat",
            target_id=str(chat.id),
            before={"enabled": True},
            after={"enabled": False},
            reason="Bot removed from chat",
        )
        await db.commit()


def create_telegram_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    engine = build_engine(settings)
    sessionmaker = build_sessionmaker(engine)
    bot = Bot(settings.telegram_bot_token) if settings.telegram_bot_token else None

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        task = (
            asyncio.create_task(poll(bot, handle))
            if bot and settings.telegram_polling and not settings.telegram_webhook_secret
            else None
        )
        try:
            yield
        finally:
            if task:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
            if bot:
                await bot.session.close()
            await engine.dispose()

    app = FastAPI(
        title="MailSec Telegram Inbound", docs_url=None, redoc_url=None, lifespan=lifespan
    )
    app.state.engine = engine
    app.state.sessionmaker = sessionmaker

    @app.exception_handler(AppError)
    async def app_error_handler(request: Request, exc: AppError):
        return problem_response(
            request, exc.status_code, exc.code, exc.title, exc.detail, exc.errors, exc.headers
        )

    @app.get("/health/live")
    async def live():
        return {"status": "ok"}

    @app.post("/telegram/webhook")
    async def webhook(
        request: Request,
        x_telegram_bot_api_secret_token: str | None = Header(default=None),
    ):
        if not settings.telegram_webhook_secret or not hmac.compare_digest(
            settings.telegram_webhook_secret, x_telegram_bot_api_secret_token or ""
        ):
            raise AppError(403, "WEBHOOK_SECRET_INVALID", "Forbidden", "Invalid webhook secret")
        if bot is None:
            raise AppError(
                503, "TELEGRAM_NOT_CONFIGURED", "Telegram is not configured", "Bot token is missing"
            )
        return await handle(Update.model_validate(await request.json()))

    async def handle(update):
        membership = update.my_chat_member
        if membership is not None:
            async with sessionmaker() as db:
                await sync_chat_membership(
                    db,
                    membership.chat.id,
                    membership.chat.title,
                    membership.new_chat_member.status,
                )
            return {"ok": True}
        message = update.message
        if message is None or not (message.text or "").strip():
            return {"ok": True}
        command = message.text.split(maxsplit=1)[0].split("@", 1)[0]
        if message.chat.type == "private":
            if command in {"/start", "/help", "/status", "/latest", "/cve", "/auto", "/sources"}:
                async with sessionmaker() as db:
                    await personal(bot, db, message, command)
            return {"ok": True}
        if command not in {"/start", "/help", "/status"}:
            return {"ok": True}
        async with sessionmaker() as db:
            chat = await db.scalar(
                select(TelegramChat).where(
                    TelegramChat.telegram_chat_id == message.chat.id,
                    TelegramChat.removed_at.is_(None),
                    TelegramChat.enabled.is_(True),
                )
            )
            if chat is None:
                return {"ok": True}
            if command in {"/start", "/help"}:
                await bot.send_message(message.chat.id, HELP_TEXT)
                return {"ok": True}
            if message.from_user is None:
                return {"ok": True}
            link = await linked(db, message.from_user.id)
            if link is None:
                await bot.send_message(
                    message.chat.id, "Команда /status доступна только связанным администраторам."
                )
                return {"ok": True}
            permissions = {
                permission.code for role in link.user.roles for permission in role.permissions
            }
            if not link.user.is_active or "dashboard:read" not in permissions:
                await bot.send_message(message.chat.id, "Недостаточно прав для команды /status.")
                return {"ok": True}
            await add_audit(
                db,
                actor_user_id=link.user.id,
                action="telegram.command.status",
                target_type="telegram_chat",
                target_id=str(chat.id),
                actor_type="TELEGRAM",
            )
            await db.commit()
            await bot.send_message(
                message.chat.id,
                f"MailSec Intelligence: система доступна. Чат: {chat.title}.",
            )
        return {"ok": True}

    return app


app = create_telegram_app()
