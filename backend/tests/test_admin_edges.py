from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.api.routes.chats import chat_response
from app.core.errors import AppError
from app.models.base import utcnow
from app.models.system import Operation
from app.schemas.telegram import TelegramChatCreate
from app.services import chats, moderation, registration, signals, users
from app.services.bulk import Batch
from app.telegram_bot import sync_chat_membership


async def test_tag_and_unrelated_candidates(app):
    with pytest.raises(ValueError, match="Tag required"):
        Batch(items=[{"id": uuid4(), "version": 1}], action="tag")
    async with app.state.sessionmaker() as db:
        assert await signals.candidates(db, []) == []
        assert (
            signals.suggestions(
                {"name": "Exchange", "description": "test", "products": ["Exchange"]},
                [("other", {"Office"}, set(), set())],
            )
            == []
        )
        items = await moderation.list_moderation_items(
            db, status="APPROVED", query_text=None, limit=10, offset=0
        )
        assert items.total == 0


async def test_missing_permissions_and_unknown_role(app, monkeypatch):
    monkeypatch.setattr(registration, "READ_ONLY_PERMISSIONS", {"new:read"})
    async with app.state.sessionmaker() as db:
        role = await registration.ensure_read_only_role(db)
        assert [p.code for p in role.permissions] == ["new:read"]
        from app.models.auth import User

        user = User(email="user@example.org", password_hash="unused", roles=[role])
        db.add(user)
        await db.flush()
        with pytest.raises(AppError) as error:
            await users.update_user_role(
                db,
                user.id,
                role_code="MISSING",
                expected_version=user.version,
                actor_user_id=app.state.test_admin["id"],
                reason="role not configured",
            )
        assert error.value.code == "ROLE_NOT_FOUND"


async def test_expired_block_and_operation_lookup(app, client, admin_auth):
    actor = app.state.test_admin["id"]
    async with app.state.sessionmaker() as db:
        await sync_chat_membership(db, -100991, None, "left")
        chat = await chats.create_chat(
            db, TelegramChatCreate(telegram_chat_id=-100991, title="Fixture"), actor
        )
        await sync_chat_membership(db, -100991, None, "kicked")
        assert not chat_response(chat).enabled
        chat = await chats.set_chat_enabled(db, chat.id, True, actor, "fixture")
        chat.blocked_until = utcnow() - timedelta(seconds=2)
        await chats.assert_chat_can_receive(db, chat)
        op = await chats.create_test_publication(db, chat.id, actor, "operation-fixture")
        res = await client.get(f"/api/v1/operations/{op.id}")
        assert res.status_code == 200 and res.json()["status"] == "QUEUED"
        await db.delete(op)
        await db.commit()
        with pytest.raises(AppError) as error:
            await chats.create_test_publication(db, chat.id, actor, "operation-fixture")
        assert error.value.code == "OPERATION_MISSING"
        assert not await db.scalar(select(Operation))
