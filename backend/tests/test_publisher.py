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


async def test_delivery_errors_and_counters(app, monkeypatch):
    from unittest.mock import AsyncMock

    from aiogram.exceptions import TelegramBadRequest, TelegramNetworkError, TelegramRetryAfter
    from aiogram.methods import SendMessage
    from sqlalchemy import select

    from app.models.base import utcnow
    from app.models.telegram import PublicationHistory
    from app.services.publisher import dispatch_pending

    _, pid = await _prepare_publication(app)
    settings = app.state.settings.model_copy(update={"publisher_max_attempts": 5})
    method = SendMessage(chat_id=1, text="fixture")
    bot = FakeBot()
    bot.send_message = AsyncMock(
        side_effect=[
            TelegramRetryAfter(method=method, message="rate", retry_after=30),
            TelegramNetworkError(method=method, message="offline"),
            TelegramBadRequest(method=method, message="invalid"),
        ]
    )
    async with app.state.sessionmaker() as db:
        for i in range(1, 4):
            start = utcnow()
            pub = await deliver_publication(db, settings, pid, bot=bot)
            assert pub.attempt_count == i
            assert pub.status == ("FAILED" if i == 3 else "RETRY_SCHEDULED")
            if i < 3:
                assert (pub.next_attempt_at - start).total_seconds() >= (30 if i == 1 else 4)
                assert await dispatch_pending(db, settings) == 0
                pub.next_attempt_at = start
                await db.commit()
        assert await dispatch_pending(db, settings) == 0
        history = list(
            await db.scalars(select(PublicationHistory).order_by(PublicationHistory.attempt_number))
        )
        assert [h.status for h in history] == ["RETRY_SCHEDULED", "RETRY_SCHEDULED", "FAILED"]
        assert history[0].telegram_error_code == 429


async def test_dispatch_missing_configuration(app):
    from sqlalchemy import select

    from app.models.telegram import Publication
    from app.services.publisher import dispatch_pending

    await _prepare_publication(app)
    async with app.state.sessionmaker() as db:
        settings = app.state.settings.model_copy(update={"telegram_bot_token": ""})
        assert await dispatch_pending(db, settings) == 1
        pub = await db.scalar(select(Publication))
        assert pub.status == "FAILED" and "not configured" in pub.last_error
        assert await dispatch_pending(db, settings) == 0


async def test_exhausted_attempts(app):
    _, pid = await _prepare_publication(app)
    bot = FakeBot()
    async with app.state.sessionmaker() as db:
        pub = await deliver_publication(
            db, app.state.settings.model_copy(update={"publisher_max_attempts": 0}), pid, bot=bot
        )
        assert pub.status == "FAILED" and not bot.calls


def test_block_reasons_and_redaction():
    from datetime import timedelta

    from app.models.base import utcnow
    from app.services.publisher import _block_reason

    now = utcnow()
    chat = SimpleNamespace(enabled=True, removed_at=now, blocked_until=None)
    assert "removed" in _block_reason(chat, True)
    chat.removed_at = None
    for date in (now, now.replace(tzinfo=None)):
        chat.blocked_until = date + timedelta(days=1)
        assert "temporarily" in _block_reason(chat, True)
        chat.blocked_until = date - timedelta(days=1)
        assert _block_reason(chat, True) is None
    assert _redact("test", None) == "test"


async def test_global_stop_blocks_queued_requests(app):
    from sqlalchemy import select

    from app.models.telegram import Publication
    from app.services.publisher import dispatch_pending

    await _prepare_publication(app)
    async with app.state.sessionmaker() as db:
        db.add(SystemSetting(key="telegram.publishing_enabled", value=False))
        await db.commit()
        assert await dispatch_pending(db, app.state.settings) == 1
        assert await db.scalar(select(Publication.status)) == "BLOCKED"


async def test_history_defaults_to_utc(app):
    from uuid import UUID

    from app.models.telegram import PublicationHistory

    _, ref = await _prepare_publication(app)
    async with app.state.sessionmaker() as db:
        row = PublicationHistory(publication_id=UUID(str(ref)), attempt_number=1, status="SENDING")
        db.add(row)
        await db.flush()
        assert row.created_at.utcoffset().total_seconds() == 0


async def test_no_replay_after_result_commit_failure(app, monkeypatch):
    from datetime import timedelta

    import pytest
    from sqlalchemy import select
    from sqlalchemy.exc import OperationalError

    from app.models.base import utcnow
    from app.models.telegram import PublicationHistory
    from app.services.publisher import dispatch_pending

    _, ref = await _prepare_publication(app)
    bot = FakeBot()
    async with app.state.sessionmaker() as db:
        commit = db.commit

        async def fail_after_send():
            if bot.calls:
                raise OperationalError("commit", {}, Exception("database unavailable"))
            await commit()

        monkeypatch.setattr(db, "commit", fail_after_send)
        with pytest.raises(OperationalError):
            await deliver_publication(db, app.state.settings, ref, bot=bot)
        await db.rollback()

    async with app.state.sessionmaker() as db:
        pub = await deliver_publication(db, app.state.settings, ref, bot=bot)
        assert pub.status == "SENDING"
        assert await dispatch_pending(db, app.state.settings) == 0
        pub.updated_at = utcnow() - timedelta(minutes=16)
        await db.commit()
        assert await dispatch_pending(db, app.state.settings) == 0
        await db.refresh(pub)
        assert pub.status == "UNKNOWN"
        assert (await db.scalar(select(PublicationHistory))).status == "UNKNOWN"
        await deliver_publication(db, app.state.settings, ref, bot=bot)
        assert len(bot.calls) == 1


async def test_delivery_losing_atomic_claim_never_sends(app, monkeypatch):
    from sqlalchemy import Update, update

    from app.models.telegram import Publication

    _, ref = await _prepare_publication(app)
    bot = FakeBot()
    async with app.state.sessionmaker() as db:
        execute = db.execute

        async def intervening_claim(statement, *args, **kwargs):
            if isinstance(statement, Update):
                await execute(
                    update(Publication)
                    .values(status="SENDING", attempt_count=1)
                    .execution_options(synchronize_session=False)
                )
            return await execute(statement, *args, **kwargs)

        monkeypatch.setattr(db, "execute", intervening_claim)
        result = await deliver_publication(db, app.state.settings, ref, bot=bot)
        assert result.status == "SENDING" and result.attempt_count == 1
        assert not bot.calls


async def test_delivery_timeout_is_not_repeated(app):
    from unittest.mock import AsyncMock

    from aiogram.exceptions import TelegramNetworkError
    from aiogram.methods import SendMessage

    _, pid = await _prepare_publication(app)
    bot = FakeBot()
    bot.send_message = AsyncMock(
        side_effect=TelegramNetworkError(
            method=SendMessage(chat_id=1, text="fixture"), message="Request timeout error"
        )
    )
    async with app.state.sessionmaker() as db:
        for _ in range(2):
            result = await deliver_publication(db, app.state.settings, pid, bot=bot)
            assert result.status == "UNKNOWN"
    bot.send_message.assert_awaited_once()


def test_redact_before_truncating():
    assert _redact("x" * 1995 + "sensitive", "sensitive") == "x" * 1995 + "[REDA"
