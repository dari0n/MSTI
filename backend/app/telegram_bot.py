import hmac
from contextlib import asynccontextmanager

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
    "Управление whitelist и публикациями выполняется через Web UI."
)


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
        yield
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
        update = Update.model_validate(await request.json())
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
            link = await db.scalar(
                select(TelegramUserLink)
                .where(TelegramUserLink.telegram_user_id == message.from_user.id)
                .options(
                    selectinload(TelegramUserLink.user)
                    .selectinload(User.roles)
                    .selectinload(Role.permissions)
                )
            )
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
