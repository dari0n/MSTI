from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient

from app.models.telegram import TelegramChat, TelegramChatSettings
from app.telegram_bot import create_telegram_app


class FakeBot:
    def __init__(self, token):
        self.token = token
        self.calls = []
        self.session = SimpleNamespace(close=self.close)

    async def send_message(self, chat_id, text):
        self.calls.append({"chat_id": chat_id, "text": text})

    async def close(self):
        return None


@pytest.fixture
async def telegram_client(app, monkeypatch):
    bots = []

    def make_bot(token):
        bot = FakeBot(token)
        bots.append(bot)
        return bot

    monkeypatch.setattr("app.telegram_bot.Bot", make_bot)
    telegram_app = create_telegram_app(app.state.settings)
    async with app.state.sessionmaker() as db:
        chat = TelegramChat(telegram_chat_id=-100555, title="Allowed chat", enabled=True)
        chat.settings = TelegramChatSettings()
        db.add(chat)
        await db.commit()
    async with (
        telegram_app.router.lifespan_context(telegram_app),
        AsyncClient(
            transport=ASGITransport(app=telegram_app), base_url="http://testserver"
        ) as client,
    ):
        yield client, bots[0]


async def test_webhook_rejects_invalid_secret(telegram_client):
    client, bot = telegram_client
    response = await client.post("/telegram/webhook", json={})
    assert response.status_code == 403
    assert response.json()["code"] == "WEBHOOK_SECRET_INVALID"
    assert bot.calls == []


async def test_webhook_help_is_only_sent_to_allowed_chat(telegram_client):
    client, bot = telegram_client
    update = {
        "update_id": 1,
        "message": {
            "message_id": 1,
            "date": 1,
            "chat": {"id": -100555, "type": "group"},
            "text": "/help",
        },
    }
    response = await client.post(
        "/telegram/webhook",
        json=update,
        headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"},
    )
    assert response.status_code == 200
    assert len(bot.calls) == 1
    assert "Доступные команды" in bot.calls[0]["text"]

    update["message"]["chat"]["id"] = -100556
    response = await client.post(
        "/telegram/webhook",
        json=update,
        headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"},
    )
    assert response.status_code == 200
    assert len(bot.calls) == 1


async def test_webhook_reports_missing_bot_token(app):
    settings = app.state.settings.model_copy(update={"telegram_bot_token": ""})
    telegram_app = create_telegram_app(settings)
    async with (
        telegram_app.router.lifespan_context(telegram_app),
        AsyncClient(
            transport=ASGITransport(app=telegram_app), base_url="http://testserver"
        ) as client,
    ):
        response = await client.post(
            "/telegram/webhook",
            json={},
            headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"},
        )
    assert response.status_code == 503
    assert response.json()["code"] == "TELEGRAM_NOT_CONFIGURED"


def membership_update(status: str, chat_id: int = -100777, title: str = "Discovered chat"):
    bot_user = {"id": 999, "is_bot": True, "first_name": "MailSec"}
    return {
        "update_id": 10,
        "my_chat_member": {
            "chat": {"id": chat_id, "type": "supergroup", "title": title},
            "from": {"id": 123, "is_bot": False, "first_name": "Owner"},
            "date": 1,
            "old_chat_member": {"status": "left", "user": bot_user},
            "new_chat_member": {
                "status": status,
                "user": bot_user,
                **({"until_date": 0} if status == "kicked" else {}),
            },
        },
    }


async def test_bot_membership_discovers_disabled_chat(telegram_client, app):
    from sqlalchemy import select

    client, bot = telegram_client
    for _ in range(2):
        response = await client.post(
            "/telegram/webhook",
            json=membership_update("member"),
            headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"},
        )
        assert response.status_code == 200
    assert bot.calls == []
    async with app.state.sessionmaker() as db:
        chats = list(
            await db.scalars(select(TelegramChat).where(TelegramChat.telegram_chat_id == -100777))
        )
        assert len(chats) == 1
        assert chats[0].title == "Discovered chat"
        assert chats[0].enabled is False
        assert chats[0].removed_at is None


async def test_bot_removal_disables_allowed_chat(telegram_client, app):
    from sqlalchemy import select

    client, _ = telegram_client
    response = await client.post(
        "/telegram/webhook",
        json=membership_update("kicked", chat_id=-100555, title="Allowed chat"),
        headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"},
    )
    assert response.status_code == 200
    async with app.state.sessionmaker() as db:
        chat = await db.scalar(select(TelegramChat).where(TelegramChat.telegram_chat_id == -100555))
        assert chat.enabled is False
        assert chat.version == 2


async def test_status_permissions_and_empty_messages(telegram_client, app):
    from sqlalchemy import select

    from app.models.auth import TelegramUserLink, User
    from app.models.system import AuditLog

    client, bot = telegram_client
    assert (await client.get("/health/live")).json() == {"status": "ok"}

    async def command(text, sender=None):
        msg = {"message_id": 1, "date": 1, "chat": {"id": -100555, "type": "group"}, "text": text}
        if sender:
            msg["from"] = {"id": sender, "is_bot": False, "first_name": "Example"}
        response = await client.post(
            "/telegram/webhook",
            json={"update_id": 9, "message": msg},
            headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"},
        )
        assert response.json() == {"ok": True}

    for text in ("", "   ", "/other", "/status"):
        await command(text)
    assert not bot.calls
    await command("/status", 42)
    assert "связанным" in bot.calls[-1]["text"]
    async with app.state.sessionmaker() as db:
        user = await db.get(User, app.state.test_admin["id"])
        db.add(TelegramUserLink(user_id=user.id, telegram_user_id=42))
        await db.commit()
        await command("/status@bot", 42)
        assert "система доступна" in bot.calls[-1]["text"]
        user.is_active = False
        await db.commit()
        await command("/status", 42)
        assert "Недостаточно прав" in bot.calls[-1]["text"]
        assert (
            await db.scalars(select(AuditLog).where(AuditLog.action == "telegram.command.status"))
        ).one().actor_user_id == user.id


async def test_personal_read_only(telegram_client, app):
    from sqlalchemy import select

    from app.models import CVERecord, Role, TelegramUserLink, User, Vulnerability

    client, bot = telegram_client

    async def send(text, sender=42):
        msg = {
            "message_id": 2,
            "date": 1,
            "chat": {"id": 42, "type": "private"},
            "text": text,
            "from": {"id": sender, "is_bot": False, "first_name": "Test"},
        }
        response = await client.post(
            "/telegram/webhook",
            json={"update_id": 5, "message": msg},
            headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"},
        )
        assert response.status_code == 200

    await send("/auto", 43)
    await send("/auto")
    await send("/unsupported")
    assert not bot.calls
    async with app.state.sessionmaker() as db:
        user = await db.get(User, app.state.test_admin["id"])
        db.add(TelegramUserLink(user_id=user.id, telegram_user_id=42))
        key = "CVE-2099-1000"
        db.add(Vulnerability(title=key, normalization_key=key, cve=CVERecord(cve_id=key)))
        await db.commit()
        for command in ["/start", "/status", "/auto", "/sources", "/latest", "/cve " + key]:
            await send(command)
        assert len(bot.calls) == 6 and key in bot.calls[-1]["text"]
        role = await db.scalar(select(Role).where(Role.code == "ADMIN"))
        role.permissions = []
        await db.commit()
        await send("/sources")
        assert "Недостаточно" in bot.calls[-1]["text"]


async def test_polling_private_only_and_shutdown(app, monkeypatch):
    import asyncio
    from datetime import UTC, datetime
    from unittest.mock import AsyncMock

    from app import telegram_bot
    from app.telegram_bot import poll

    def item(i, kind):
        return SimpleNamespace(
            update_id=i,
            message=SimpleNamespace(date=datetime.now(UTC), chat=SimpleNamespace(type=kind)),
        )

    group, private = item(1, "group"), item(2, "private")
    handler = AsyncMock()
    bot = FakeBot("test")
    bot.get_updates = AsyncMock(
        side_effect=[RuntimeError("test"), [group, private], asyncio.CancelledError()]
    )
    with monkeypatch.context() as m:
        m.setattr(asyncio, "sleep", AsyncMock())
        with pytest.raises(asyncio.CancelledError):
            await poll(bot, handler)
    handler.assert_awaited_once_with(private)
    assert bot.get_updates.await_args.kwargs["offset"] == 3
    monkeypatch.setattr(telegram_bot, "Bot", FakeBot)
    running = asyncio.Event()

    async def worker(*args):
        running.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(telegram_bot, "poll", worker)
    test_app = create_telegram_app(
        app.state.settings.model_copy(
            update={"telegram_webhook_secret": None, "telegram_polling": True}
        )
    )
    async with test_app.router.lifespan_context(test_app):
        await asyncio.wait_for(running.wait(), timeout=3)


async def test_unknown_chat_removal_is_ignored(app):
    from app.telegram_bot import sync_chat_membership

    async with app.state.sessionmaker() as db:
        await sync_chat_membership(db, -12345, None, "left")
        assert not db.new and not db.dirty
