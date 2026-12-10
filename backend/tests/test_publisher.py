from types import SimpleNamespace

from app.models.system import SystemSetting
from app.services.chats import create_test_publication, set_chat_enabled
from app.services.publisher import _redact, deliver_publication


class FakeBot:
    def __init__(self):
        self.calls = []

    async def send_message(self, chat_id, text):
        self.calls.append({"chat_id": chat_id, "text": text})
        return SimpleNamespace(message_id=777)


async def _prepare_publication(app, enabled=True):
    from app.schemas.telegram import TelegramChatCreate
    from app.services.chats import create_chat

    async with app.state.sessionmaker() as db:
        chat = await create_chat(
            db,
            TelegramChatCreate(telegram_chat_id=-100999, title="Publisher test"),
            app.state.test_admin["id"],
        )
        if enabled:
            chat = await set_chat_enabled(
                db, chat.id, True, app.state.test_admin["id"], "Test setup"
            )
        operation = await create_test_publication(
            db, chat.id, app.state.test_admin["id"], "publisher-test-key"
        )
        return chat.id, operation.result_ref


async def test_publisher_sends_once_and_records_message(app):
    chat_id, publication_id = await _prepare_publication(app)
    bot = FakeBot()
    async with app.state.sessionmaker() as db:
        publication = await deliver_publication(db, app.state.settings, publication_id, bot=bot)
        assert publication.status == "SENT"
        assert publication.telegram_message_id == 777
        publication = await deliver_publication(db, app.state.settings, publication_id, bot=bot)
        assert publication.status == "SENT"
    assert len(bot.calls) == 1


async def test_publisher_rechecks_disabled_chat(app):
    chat_id, publication_id = await _prepare_publication(app)
    async with app.state.sessionmaker() as db:
        await set_chat_enabled(
            db, chat_id, False, app.state.test_admin["id"], "Disable before delivery"
        )
    bot = FakeBot()
    async with app.state.sessionmaker() as db:
        publication = await deliver_publication(db, app.state.settings, publication_id, bot=bot)
        assert publication.status == "BLOCKED"
    assert bot.calls == []


async def test_publisher_rechecks_global_kill_switch(app):
    _, publication_id = await _prepare_publication(app)
    async with app.state.sessionmaker() as db:
        db.add(SystemSetting(key="telegram.publishing_enabled", value=False))
        await db.commit()
    bot = FakeBot()
    async with app.state.sessionmaker() as db:
        publication = await deliver_publication(db, app.state.settings, publication_id, bot=bot)
        assert publication.status == "BLOCKED"
    assert bot.calls == []


def test_secret_redaction():
    assert _redact("failed for token 123:secret", "123:secret") == "failed for token [REDACTED]"
