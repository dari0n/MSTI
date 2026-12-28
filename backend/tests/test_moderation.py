from types import SimpleNamespace
from uuid import UUID

import pytest
from sqlalchemy import func, select

from app.connectors.builtin import NormalizedRecord
from app.core.errors import AppError
from app.models.intelligence import Source, Vulnerability
from app.models.moderation import ModerationItem
from app.models.system import AuditLog
from app.models.telegram import Publication, TelegramChat, TelegramChatSettings
from app.services.intelligence import ingest_record
from app.services.moderation import approve_moderation_item
from app.services.publisher import deliver_publication


class FakeBot:
    def __init__(self):
        self.calls = []

    async def send_message(self, chat_id, text, **options):
        self.calls.append({"chat_id": chat_id, "text": text, **options})
        return SimpleNamespace(message_id=9901)


def _chat(
    telegram_id: int,
    *,
    mode: str = "APPROVAL_REQUIRED",
    products: list[dict] | None = None,
) -> TelegramChat:
    chat = TelegramChat(
        telegram_chat_id=telegram_id, title=f"Moderation {telegram_id}", enabled=True
    )
    chat.settings = TelegramChatSettings(
        severity_filter=["CRITICAL", "HIGH"],
        category_filter=[],
        vendor_product_filter=products or [],
        publication_mode=mode,
    )
    return chat


async def _ingest(
    db,
    cve_id: str,
    score: float | None,
    *,
    summary: str = "Synthetic moderation fixture",
) -> Vulnerability:
    source = await db.scalar(select(Source).where(Source.type == "MODERATION_TEST"))
    if source is None:
        source = Source(
            name="Moderation fixture",
            type="MODERATION_TEST",
            base_url="https://example.invalid",
            enabled=False,
        )
        db.add(source)
        await db.flush()
    record = NormalizedRecord(
        external_id=cve_id,
        cve_id=cve_id,
        title=f"Moderation fixture {cve_id}",
        summary=summary,
        url=f"https://example.invalid/{cve_id}",
        published_at=None,
        modified_at=None,
        raw={"fixture": cve_id, "summary": summary},
        cvss_score=score,
        cvss_version="3.1" if score is not None else None,
        cvss_source="MODERATION_TEST" if score is not None else None,
        products=[{"vendor": "Postfix", "product": "Postfix"}],
    )
    await ingest_record(db, source, record)
    vulnerability = await db.scalar(
        select(Vulnerability).where(Vulnerability.normalization_key == cve_id)
    )
    assert vulnerability is not None
    return vulnerability


async def test_approval_api_creates_outbox_history_and_fake_delivery(
    app, client, admin_auth, monkeypatch
):
    monkeypatch.setattr(
        "app.api.routes.moderation.deliver_publication_task.delay", lambda publication_id: None
    )
    async with app.state.sessionmaker() as db:
        chat = _chat(-100301)
        db.add(chat)
        await _ingest(db, "CVE-2099-1001", 9.8)
        await db.commit()
        assert await db.scalar(select(func.count(Publication.id))) == 0
        item = await db.scalar(select(ModerationItem))
        assert item is not None
        assert item.reason_code == "APPROVAL_REQUIRED"
        item_id = item.id

        # Identical source content does not enqueue a second review.
        await _ingest(db, "CVE-2099-1001", 9.8)
        assert await db.scalar(select(func.count(ModerationItem.id))) == 1

    response = await client.get("/api/v1/moderation?q=CVE-2099-1001", headers=admin_auth)
    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["items"][0]["subject"] == "CVE-2099-1001"
    assert response.json()["items"][0]["chat_title"] == chat.title

    response = await client.get(f"/api/v1/moderation/{item_id}", headers=admin_auth)
    assert response.status_code == 200
    assert response.headers["etag"] == '"1"'
    assert [entry["action"] for entry in response.json()["history"]] == ["SUBMITTED"]

    response = await client.post(
        f"/api/v1/moderation/{item_id}/approve",
        json={"reason": "Verified against the source"},
        headers=admin_auth,
    )
    assert response.status_code == 428
    response = await client.post(
        f"/api/v1/moderation/{item_id}/approve",
        json={"reason": "Verified against the source"},
        headers={**admin_auth, "If-Match": '"99"'},
    )
    assert response.status_code == 409

    response = await client.post(
        f"/api/v1/moderation/{item_id}/approve",
        json={"reason": "Verified against the source"},
        headers={**admin_auth, "If-Match": '"1"'},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "APPROVED"
    assert response.json()["resource_version"] == 2
    publication_id = response.json()["publication_id"]
    assert publication_id is not None

    async with app.state.sessionmaker() as db:
        publication = await db.get(Publication, UUID(publication_id))
        assert publication is not None
        assert publication.payload["subject"] == "CVE-2099-1001"
        assert publication.requested_by_user_id == app.state.test_admin["id"]
        bot = FakeBot()
        delivered = await deliver_publication(db, app.state.settings, publication.id, bot=bot)
        assert delivered.status == "SENT"
        assert bot.calls[0]["chat_id"] == -100301
        audit = await db.scalar(
            select(AuditLog).where(
                AuditLog.action == "moderation.approve",
                AuditLog.target_id == str(item_id),
            )
        )
        assert audit is not None
        assert audit.reason == "Verified against the source"

    response = await client.post(
        f"/api/v1/moderation/{item_id}/approve",
        json={"reason": "Duplicate approval attempt"},
        headers={**admin_auth, "If-Match": '"2"'},
    )
    assert response.status_code == 409
    response = await client.get(f"/api/v1/moderation/{item_id}", headers=admin_auth)
    assert [entry["action"] for entry in response.json()["history"]] == ["SUBMITTED", "APPROVE"]


async def test_missing_cvss_requires_explicit_approval_even_for_automatic_chat(app):
    async with app.state.sessionmaker() as db:
        chat = _chat(-100302, mode="AUTOMATIC")
        db.add(chat)
        await _ingest(db, "CVE-2099-1002", None)
        assert await db.scalar(select(func.count(Publication.id))) == 0
        item = await db.scalar(select(ModerationItem))
        assert item is not None
        assert item.reason_code == "MISSING_CVSS"
        assert item.severity is None
        assert "Требуется проверка аналитика" in item.payload["text"]

        approved = await approve_moderation_item(
            db,
            item.id,
            1,
            app.state.test_admin["id"],
            "Analyst reviewed the advisory without CVSS",
        )
        assert approved.status == "APPROVED"
        publication = await db.get(Publication, approved.publication_id)
        assert publication is not None
        assert publication.payload["severity"] is None
        bot = FakeBot()
        delivered = await deliver_publication(db, app.state.settings, publication.id, bot=bot)
        assert delivered.status == "SENT"
        assert len(bot.calls) == 1


async def test_reject_never_creates_publication(app, client, admin_auth):
    async with app.state.sessionmaker() as db:
        chat = _chat(-100303)
        db.add(chat)
        await _ingest(db, "CVE-2099-1003", 7.5)
        await db.commit()
        item_id = (await db.scalar(select(ModerationItem))).id

    response = await client.post(
        f"/api/v1/moderation/{item_id}/reject",
        json={"reason": "Not relevant after source review"},
        headers={**admin_auth, "If-Match": '"1"'},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "REJECTED"
    assert response.json()["publication_id"] is None

    async with app.state.sessionmaker() as db:
        item = await db.get(ModerationItem, item_id)
        target = await db.get(TelegramChat, item.chat_id)
        target.settings.publication_mode = "AUTOMATIC"
        await db.commit()
        url = f"/api/v1/vulnerabilities/{item.vulnerability_id}/telegram"
        url += f"?chat_id={item.chat_id}&version={item.vulnerability_revision}"
        result = await client.post(url, headers=admin_auth)
        assert result.json() == {"status": "REJECTED"}
        assert await db.scalar(select(func.count(Publication.id))) == 0
    response = await client.post(
        f"/api/v1/moderation/{item_id}/reject",
        json={"reason": "Duplicate rejection attempt"},
        headers={**admin_auth, "If-Match": '"2"'},
    )
    assert response.status_code == 409


async def test_approval_rechecks_current_chat_filters(app):
    async with app.state.sessionmaker() as db:
        chat = _chat(
            -100304,
            products=[{"vendor": "Postfix", "product": "Postfix"}],
        )
        db.add(chat)
        await _ingest(db, "CVE-2099-1004", 8.1)
        await db.commit()
        item = await db.scalar(select(ModerationItem))
        assert item is not None
        chat.settings.vendor_product_filter = [
            {"vendor": "Microsoft", "product": "Exchange Server"}
        ]
        await db.commit()

        with pytest.raises(AppError) as error:
            await approve_moderation_item(
                db,
                item.id,
                1,
                app.state.test_admin["id"],
                "Attempt after a filter change",
            )
        assert error.value.code == "MODERATION_FILTERS_CHANGED"
        assert await db.scalar(select(func.count(Publication.id))) == 0
        await db.refresh(item)
        assert item.status == "PENDING"


async def test_approval_rechecks_current_category_filter(app):
    async with app.state.sessionmaker() as db:
        chat = _chat(-100305)
        chat.settings.category_filter = ["RCE"]
        db.add(chat)
        vulnerability = await _ingest(
            db,
            "CVE-2099-1005",
            9.8,
            summary="Remote code execution in the mail gateway",
        )
        assert vulnerability.categories == ["RCE"]
        item = await db.scalar(select(ModerationItem))
        assert item is not None
        assert item.payload["categories"] == ["RCE"]

        chat.settings.category_filter = ["SQL_INJECTION"]
        await db.commit()
        with pytest.raises(AppError) as error:
            await approve_moderation_item(
                db,
                item.id,
                1,
                app.state.test_admin["id"],
                "Attempt after a category filter change",
            )
        assert error.value.code == "MODERATION_FILTERS_CHANGED"
        assert await db.scalar(select(func.count(Publication.id))) == 0


async def test_moderation_errors_and_queue_fallback(app, client, admin_auth, monkeypatch):
    from uuid import uuid4

    from app.services.moderation import list_moderation_items

    url = "/api/v1/moderation"
    assert (await client.get(url + "?status=unknown")).status_code == 400
    missing = url + "/" + str(uuid4())
    assert (await client.get(missing)).status_code == 404

    async def approve(path):
        return await client.post(
            path + "/approve",
            json={"reason": "review fixture"},
            headers={**admin_auth, "If-Match": "1"},
        )

    assert (await approve(missing)).status_code == 404
    async with app.state.sessionmaker() as db:
        chat = _chat(-1099)
        db.add(chat)
        await _ingest(db, "CVE-2099-2020", 9.1)
        chat.settings.severity_filter = ["LOW"]
        await db.commit()
        page = await list_moderation_items(db, status=None, query_text=None, limit=1, offset=0)
        assert page.total == 1
        path = url + "/" + str(page.items[0].id)
        assert (await approve(path)).json()["code"] == "MODERATION_FILTERS_CHANGED"
        chat.settings.severity_filter = ["CRITICAL"]
        await db.commit()

        def offline(*args):
            raise RuntimeError("offline")

        monkeypatch.setattr("app.api.routes.moderation.deliver_publication_task.delay", offline)
        assert (await approve(path)).json()["status"] == "APPROVED"
        assert (await db.scalar(select(Publication))).status == "PENDING"


@pytest.mark.parametrize("existing", [False, True])
async def test_moderation_outbox_race(app, monkeypatch, existing):
    from sqlalchemy.exc import IntegrityError

    from app.services.intelligence_publications import intelligence_delivery_key

    async with app.state.sessionmaker() as db:
        chat = _chat(-1056)
        db.add(chat)
        record = await _ingest(db, "CVE-2099-1414", 9)
        await db.commit()
        item = await db.scalar(select(ModerationItem))
        key = intelligence_delivery_key(chat.id, record)
        params = (db, item.id, item.version, app.state.test_admin["id"], "review fixture")
        if existing:
            pub = Publication(
                chat_id=chat.id, delivery_key=key, payload=item.payload, kind=item.kind
            )
            db.add(pub)
            await db.commit()
            approved = await approve_moderation_item(*params)
            assert approved.publication_id == pub.id
            assert await db.scalar(select(func.count(Publication.id))) == 1
        else:

            def concurrent_insert():
                raise IntegrityError("duplicate key", {}, ValueError())

            monkeypatch.setattr(db, "begin_nested", concurrent_insert)
            with pytest.raises(AppError) as error:
                await approve_moderation_item(*params)
            assert error.value.code == "PUBLICATION_ALREADY_EXISTS"
            await db.rollback()
            assert await db.scalar(select(ModerationItem.status)) == "PENDING"
            assert not await db.scalar(select(Publication))


async def test_direct_channel_archives_old_queue(app, client, admin_auth):
    from app.services.dashboard import get_dashboard_summary

    async with app.state.sessionmaker() as db:
        chat = _chat(-1008123)
        db.add(chat)
        await _ingest(db, "CVE-2099-8181", 9.8)
        await db.commit()
        item = await db.scalar(select(ModerationItem))
        chat.settings.publication_mode = "LIVE_CVE"
        await db.commit()
        assert not (await get_dashboard_summary(db))["moderation_pending"]
        path = "/api/v1/moderation"
        assert not (await client.get(path)).json()["items"]
        archive = (await client.get(path + "?status=ARCHIVED")).json()
        assert archive["items"][0]["status"] == "ARCHIVED"
        response = await client.post(
            f"{path}/{item.id}/approve",
            headers={**admin_auth, "If-Match": f'"{item.version}"'},
            json={"reason": "obsoleted queue entry"},
        )
        assert response.status_code == 409
        assert not await db.scalar(select(Publication))
