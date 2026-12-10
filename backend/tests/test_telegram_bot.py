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
    async with AsyncClient(
        transport=ASGITransport(app=telegram_app), base_url="http://testserver"
    ) as client:
        yield client, bots[0]
    await telegram_app.state.engine.dispose()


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
    async with AsyncClient(
        transport=ASGITransport(app=telegram_app), base_url="http://testserver"
    ) as client:
        response = await client.post(
            "/telegram/webhook",
            json={},
            headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"},
        )
    assert response.status_code == 503
    assert response.json()["code"] == "TELEGRAM_NOT_CONFIGURED"
