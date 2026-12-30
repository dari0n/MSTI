from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from app.connectors.builtin import NormalizedRecord
from app.models.base import utcnow
from app.models.intelligence import Source, Vulnerability
from app.models.system import SystemSetting
from app.models.telegram import Publication, TelegramChat, TelegramChatSettings
from app.services.intelligence import ingest_record
from app.services.intelligence_publications import (
    cvss_severity,
    enqueue_vulnerability_notifications,
)
from app.services.publisher import deliver_publication


@pytest.fixture(autouse=True)
async def automatic_mode(app):
    async with app.state.sessionmaker() as db:
        db.add(SystemSetting(key="telegram.auto_first", value=True))
        await db.commit()


class FakeBot:
    def __init__(self):
        self.calls = []

    async def send_message(self, chat_id, text, **options):
        self.calls.append({"chat_id": chat_id, "text": text, **options})
        return SimpleNamespace(message_id=778)


def _chat(
    telegram_id: int,
    title: str,
    products: list[dict],
    *,
    enabled: bool = True,
    severity: list[str] | None = None,
    mode: str = "AUTOMATIC",
    categories: list[str] | None = None,
    blocked: bool = False,
) -> TelegramChat:
    chat = TelegramChat(
        telegram_chat_id=telegram_id,
        title=title,
        enabled=enabled,
        blocked_until=utcnow() + timedelta(hours=1) if blocked else None,
    )
    chat.settings = TelegramChatSettings(
        severity_filter=severity or ["CRITICAL", "HIGH"],
        vendor_product_filter=products,
        publication_mode=mode,
        category_filter=categories or [],
    )
    return chat


async def _ingest(
    db,
    cve_id: str,
    score: float | None,
    products: list[dict],
    *,
    summary: str = "Synthetic fixture for delivery tests",
) -> Vulnerability:
    source = await db.scalar(select(Source).where(Source.type == "DELIVERY_TEST"))
    if source is None:
        source = Source(
            name="Delivery fixture",
            type="DELIVERY_TEST",
            base_url="https://example.invalid",
            enabled=False,
        )
        db.add(source)
        await db.flush()
    record = NormalizedRecord(
        external_id=cve_id,
        cve_id=cve_id,
        title=f"Fixture {cve_id}",
        summary=summary,
        url=f"https://example.invalid/{cve_id}",
        published_at=None,
        modified_at=None,
        raw={"fixture": cve_id, "summary": summary},
        cvss_score=score,
        cvss_version="3.1" if score is not None else None,
        cvss_source="FIXTURE" if score is not None else None,
        products=products,
    )
    await ingest_record(db, source, record)
    return await db.scalar(select(Vulnerability).where(Vulnerability.normalization_key == cve_id))


async def test_postfix_and_exchange_outbox_dedupe_and_fake_delivery(app):
    async with app.state.sessionmaker() as db:
        postfix = _chat(
            -100201,
            "Postfix alerts",
            [{"vendor": "Postfix", "product": "Postfix"}],
        )
        exchange = _chat(
            -100202,
            "Exchange alerts",
            [{"vendor": "Microsoft", "product": "Exchange Server"}],
        )
        db.add_all([postfix, exchange])
        await db.flush()

        await _ingest(
            db,
            "CVE-2099-0001",
            9.8,
            [
                {
                    "vendor": "Postfix",
                    "product": "Postfix",
                    "version_ranges": [
                        {"version_scheme": "SEMVERS", "introduced": "3.8.0", "fixed": "3.8.1"}
                    ],
                }
            ],
        )
        await _ingest(
            db,
            "CVE-2099-0002",
            8.1,
            [{"vendor": "Microsoft", "product": "Exchange Server"}],
        )
        await db.commit()

        publications = list((await db.scalars(select(Publication))).all())
        assert len(publications) == 2
        by_chat = {item.chat_id: item for item in publications}
        assert set(by_chat) == {postfix.id, exchange.id}
        assert by_chat[postfix.id].payload["subject"] == "CVE-2099-0001"
        assert "Postfix / Postfix" in by_chat[postfix.id].payload["text"]
        assert "исправлено в 3.8.1" in by_chat[postfix.id].payload["text"]
        assert by_chat[exchange.id].payload["subject"] == "CVE-2099-0002"
        assert "Exchange Server" in by_chat[exchange.id].payload["text"]

        # Re-ingesting identical source content must not create another alert.
        await _ingest(
            db,
            "CVE-2099-0001",
            9.8,
            [{"vendor": "Postfix", "product": "Postfix"}],
        )
        await _ingest(
            db,
            "CVE-2099-0002",
            8.1,
            [{"vendor": "Microsoft", "product": "Exchange Server"}],
        )
        assert await db.scalar(select(func.count(Publication.id))) == 2

        from app.services.chats import list_publications

        api_items = await list_publications(db)
        assert {item.subject for item in api_items} == {"CVE-2099-0001", "CVE-2099-0002"}

        bot = FakeBot()
        for publication in publications:
            delivered = await deliver_publication(db, app.state.settings, publication.id, bot=bot)
            assert delivered.status == "SENT"
        assert {call["chat_id"] for call in bot.calls} == {-100201, -100202}


async def test_automatic_delivery_safety_policy(app):
    async with app.state.sessionmaker() as db:
        chats = [
            _chat(-100211, "Wrong severity", [], severity=["CRITICAL"]),
            _chat(-100212, "Manual review", [], mode="APPROVAL_REQUIRED"),
            _chat(-100213, "Disabled", [], enabled=False),
            _chat(-100214, "Unknown category", [], categories=["RCE"]),
            _chat(-100215, "Blocked", [], blocked=True),
            _chat(-100216, "Allowed control", [], severity=["MEDIUM"]),
        ]
        db.add_all(chats)
        await db.flush()
        await _ingest(
            db,
            "CVE-2099-0010",
            6.5,
            [{"vendor": "Postfix", "product": "Postfix"}],
        )
        publications = list((await db.scalars(select(Publication))).all())
        assert len(publications) == 1
        assert publications[0].chat_id == chats[-1].id

        # No official CVSS means no automatic severity decision.
        await _ingest(db, "CVE-2099-0011", None, [])
        assert await db.scalar(select(func.count(Publication.id))) == 1


async def test_explicitly_unaffected_product_does_not_match_filter(app):
    async with app.state.sessionmaker() as db:
        filtered = _chat(
            -100221,
            "Red Hat only",
            [{"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 9"}],
        )
        unfiltered = _chat(-100222, "All products", [])
        db.add_all([filtered, unfiltered])
        vulnerability = await _ingest(
            db,
            "CVE-2099-0020",
            9.1,
            [
                {
                    "vendor": "Red Hat",
                    "product": "Red Hat Enterprise Linux 9",
                    "conditions": {"fix_state": "Not affected"},
                    "version_ranges": [{"status": "UNAFFECTED", "all_versions": True}],
                }
            ],
        )
        publications = list((await db.scalars(select(Publication))).all())
        assert [item.chat_id for item in publications] == [unfiltered.id]
        assert vulnerability.cve is not None


async def test_new_revision_has_new_delivery_key(app):
    async with app.state.sessionmaker() as db:
        chat = _chat(-100231, "All products", [])
        db.add(chat)
        vulnerability = await _ingest(db, "CVE-2099-0030", 7.5, [])
        assert len(await enqueue_vulnerability_notifications(db, vulnerability)) == 0
        initial_version = vulnerability.version
        vulnerability.version += 1
        assert not await enqueue_vulnerability_notifications(db, vulnerability)
        created = await enqueue_vulnerability_notifications(
            db, vulnerability, target=chat.id, actor=app.state.test_admin["id"]
        )
        assert len(created) == 1
        assert created[0].delivery_key.endswith(f":{initial_version + 1}:VULNERABILITY_ALERT")
        assert await enqueue_vulnerability_notifications(db, vulnerability) == []


def test_cvss_severity_boundaries():
    assert cvss_severity(None) is None
    assert cvss_severity(0) == "INFORMATIONAL"
    assert cvss_severity(0.1) == "LOW"
    assert cvss_severity(4.0) == "MEDIUM"
    assert cvss_severity(7.0) == "HIGH"
    assert cvss_severity(9.0) == "CRITICAL"
    assert cvss_severity(10.1) is None


async def test_category_and_vendor_only_filters(app):
    async with app.state.sessionmaker() as db:
        vendor_only = _chat(
            -100241,
            "All Microsoft products",
            [{"vendor": "Microsoft", "product": ""}],
        )
        matching_category = _chat(-100242, "RCE alerts", [], categories=["RCE"])
        wrong_category = _chat(-100243, "SQL injection only", [], categories=["SQL_INJECTION"])
        db.add_all([vendor_only, matching_category, wrong_category])
        await db.flush()

        vulnerability = await _ingest(
            db,
            "CVE-2099-0040",
            9.8,
            [
                {"vendor": "Microsoft", "product": "Exchange Server"},
                {"vendor": "Postfix", "product": "Postfix"},
            ],
            summary="Remote code execution in a messaging component",
        )
        assert vulnerability.categories == ["RCE"]
        publications = list((await db.scalars(select(Publication))).all())
        assert {item.chat_id for item in publications} == {vendor_only.id, matching_category.id}
        vendor_publication = next(item for item in publications if item.chat_id == vendor_only.id)
        assert vendor_publication.payload["categories"] == ["RCE"]
        assert vendor_publication.payload["matched_products"] == [
            {"vendor": "Microsoft", "product": "Exchange Server"}
        ]


@pytest.mark.parametrize(("mode", "score"), [("AUTOMATIC", 8), ("PRIORITY_CVE", 2.3)])
async def test_manual_post_and_toggle(app, client, admin_auth, monkeypatch, mode, score):
    from app.services import publisher

    bot = FakeBot()

    async def fake_send(self, **kwargs):
        return await bot.send_message(**kwargs)

    monkeypatch.setattr(publisher.Bot, "send_message", fake_send)

    async def toggle(enabled):
        res = await client.patch(
            "/api/v1/settings",
            json={"values": {"telegram.auto_first": enabled}, "reason": "test switch"},
            headers=admin_auth,
        )
        assert res.status_code == 200

    await toggle(False)
    async with app.state.sessionmaker() as db:
        chat = _chat(-100333, "Engineering", [], mode=mode)
        db.add(chat)
        record = await _ingest(db, "CVE-2099-0031", score, [], summary="a_b [unsafe](x)!")
        await db.commit()
        assert not await db.scalar(select(Publication))
        path = f"/api/v1/vulnerabilities/{record.id}/telegram"
        options = (await client.get(path)).json()
        assert options[0]["title"] == "Engineering"
        assert "delivery" not in options[0]
        url = path + f"?chat_id={chat.id}&version="
        assert (await client.post(url + "999", headers=admin_auth)).status_code == 409
        url += str(record.version)
        assert (await client.post(url)).status_code == 403
        assert (await client.post(url, headers=admin_auth)).json() == {"status": "SENT"}
        assert (await client.post(url, headers=admin_auth)).json()["duplicate"]
        delivery = (await client.get(path)).json()[0]["delivery"]
        assert delivery["status"] == "SENT" and delivery["message_id"] == 778
        assert delivery["sent_at"].endswith(("Z", "+00:00"))
        assert len(bot.calls) == 1
        if mode == "PRIORITY_CVE":
            return
        assert bot.calls[0]["parse_mode"] == "MarkdownV2"
        assert r"a\_b \[unsafe\]\(x\)\!" in bot.calls[0]["text"]
        await toggle(True)
        await _ingest(db, "CVE-2099-0031", 8, [], summary="updated")
        await _ingest(db, "CVE-2099-0032", 8, [])
        await db.commit()
        assert await db.scalar(select(func.count(Publication.id))) == 2
        pending = await db.scalar(select(Publication).where(Publication.status == "PENDING"))
        await toggle(False)
        assert (
            await deliver_publication(db, app.state.settings, pending.id, bot=bot)
        ).status == "BLOCKED"
        assert len(bot.calls) == 1


async def test_custom_chat_template(app, client, admin_auth, monkeypatch):
    from app.services import publisher

    bot = FakeBot()

    async def fake_send(self, **kwargs):
        return await bot.send_message(**kwargs)

    monkeypatch.setattr(publisher.Bot, "send_message", fake_send)
    async with app.state.sessionmaker() as db:
        record = await _ingest(db, "CVE-2099-0092", 8, [])
        chat = _chat(-100339, "Template", [])
        chat.settings.post_template = "{heading}\n{cvss}\n#SOC"
        db.add(chat)
        await db.commit()
        path = f"/api/v1/vulnerabilities/{record.id}/telegram"
        preview = (await client.get(path)).json()[0]["text"]
        assert preview.endswith("#SOC") and "Official" not in preview and "Описание" not in preview
        url = path + f"?chat_id={chat.id}&version={record.version}"
        assert (
            await client.post(url, json={"draft": "fake"}, headers=admin_auth)
        ).status_code == 409
        res = await client.post(url, json={"draft": preview + "\nmanual"}, headers=admin_auth)
        assert res.json()["status"] == "SENT"
        assert bot.calls[0]["text"].endswith("\\#SOC\nmanual")
        other = await _ingest(db, "CVE-2099-0093", 8, [])
        await db.commit()
        auto = await db.scalar(select(Publication).where(Publication.status == "PENDING"))
        assert auto.payload["text"].endswith("#SOC")
        assert str(other.id) == auto.payload["vulnerability_id"]


@pytest.mark.parametrize(
    ("start", "end", "hour", "expected"),
    [
        ("23:00", "08:00", 23, True),
        ("23:00", "08:00", 0, True),
        ("23:00", "08:00", 8, False),
        ("10:00", "14:00", 9, False),
        ("10:00", "14:00", 12, True),
        ("10:00", "14:00", 14, False),
    ],
)
def test_quiet_boundaries(start, end, hour, expected):
    from app.services.telegram_schedule import QuietHours

    assert (
        QuietHours(enabled=True, start=start, end=end).active(utcnow().replace(hour=hour, minute=0))
        is expected
    )


async def test_quiet_api(client, admin_auth):
    url = "/api/v1/settings"
    assert (await client.get(url)).json()["values"]["telegram.quiet_hours"]["enabled"] is False
    for value in [
        {"telegram.quiet_hours": {"enabled": True, "start": "24:00"}},
        {"telegram.quiet_hours": {"enabled": "false"}},
        {"telegram.quiet_hours": {"start": "09:00", "end": "09:00"}},
        {"system.timezone": "Bad/Zone"},
    ]:
        assert (
            await client.patch(url, headers=admin_auth, json={"values": value, "reason": "invalid"})
        ).status_code == 422
    values = {
        "system.timezone": "Europe/Moscow",
        "telegram.quiet_hours": {"enabled": True, "start": "21:30", "end": "07:00"},
    }
    result = await client.patch(url, headers=admin_auth, json={"values": values, "reason": "test"})
    assert result.json()["values"]["telegram.quiet_hours"] == values["telegram.quiet_hours"]


async def test_quiet_delivery_and_retry(app, monkeypatch):
    from app.services import publisher

    now = utcnow().replace(hour=21, minute=0)
    monkeypatch.setattr(publisher, "utcnow", lambda: now)
    bot = FakeBot()
    async with app.state.sessionmaker() as db:
        db.add_all(
            [
                _chat(-101, "quiet", []),
                SystemSetting(key="system.timezone", value="Europe/Moscow"),
                SystemSetting(key="telegram.quiet_hours", value={"enabled": True}),
            ]
        )
        await _ingest(db, "CVE-2099-0111", 8, [])
        await db.commit()
        pub = await db.scalar(select(Publication))
        assert await publisher.dispatch_pending(db, app.state.settings) == 0
        await deliver_publication(db, app.state.settings, pub.id, bot=bot)
        assert pub.attempt_count == 0 and not bot.calls
        pub.status = "RETRY_SCHEDULED"
        pub.next_attempt_at = now - timedelta(seconds=1)
        await db.commit()
        await deliver_publication(db, app.state.settings, pub.id, bot=bot)
        assert not bot.calls
        now += timedelta(hours=8)
        await deliver_publication(db, app.state.settings, pub.id, bot=bot)
        assert len(bot.calls) == 1


async def test_daily_summary_unique(app):
    from app.services.telegram_schedule import queue_digests

    now = utcnow().replace(hour=11)
    async with app.state.sessionmaker() as db:
        chat = _chat(-102, "daily", [])
        chat.settings.daily_at = "09:00"
        db.add(chat)
        await _ingest(db, "CVE-2099-0112", 9, [])
        pub = await db.scalar(select(Publication))
        pub.status = "SENT"
        pub.sent_at = now - timedelta(days=1)
        await db.commit()
        await queue_digests(db, now.replace(hour=8))
        assert not await db.scalar(select(Publication).where(Publication.kind == "DAILY_DIGEST"))
        for _ in range(2):
            await queue_digests(db, now)
        digest = (
            await db.scalars(select(Publication).where(Publication.kind == "DAILY_DIGEST"))
        ).one()
        assert "CVE-2099-0112" in digest.payload["text"]
        chat.settings.daily_at = ""
        await db.commit()
        bot = FakeBot()
        await deliver_publication(db, app.state.settings, digest.id, bot=bot)
        assert digest.status == "BLOCKED" and not bot.calls


async def test_edit_auto_only(app):
    from unittest.mock import AsyncMock

    bot = FakeBot()
    bot.edit_message_text = AsyncMock(return_value=True)
    async with app.state.sessionmaker() as db:
        chat = _chat(-103, "edits", [])
        chat.settings.edit_updates = True
        db.add(chat)
        await _ingest(db, "CVE-2099-0113", 9, [])
        await db.commit()
        pub = await db.scalar(select(Publication))
        await deliver_publication(db, app.state.settings, pub.id, bot=bot)
        await _ingest(db, "CVE-2099-0113", 8, [], summary="Revised")
        await db.commit()
        edit = await db.scalar(select(Publication).where(Publication.status == "PENDING"))
        await _ingest(db, "CVE-2099-0113", 8.5, [], summary="Final")
        await db.commit()
        assert edit.payload["edit_id"] == 778
        assert "8.5" in edit.payload["text"]
        await deliver_publication(db, app.state.settings, edit.id, bot=bot)
        assert len(bot.calls) == 1
        assert bot.edit_message_text.await_args.kwargs["message_id"] == 778
        assert "HIGH" in bot.edit_message_text.await_args.kwargs["text"]


@pytest.mark.parametrize("change", [None, "revision", "mode", "severity", "disabled"])
async def test_schedule_manual(app, client, admin_auth, monkeypatch, change):
    from app.services import publisher

    bot = FakeBot()
    now = utcnow()
    async with app.state.sessionmaker() as db:
        chat = _chat(-104, "schedule", [])
        db.add(chat)
        setting = await db.scalar(
            select(SystemSetting).where(SystemSetting.key == "telegram.auto_first")
        )
        setting.value = False
        record = await _ingest(db, "CVE-2099-0114", 9, [])
        await db.commit()
        url = f"/api/v1/vulnerabilities/{record.id}/telegram"
        params = {
            "version": record.version,
            "chat_id": str(chat.id),
            "scheduled_at": now.isoformat(),
        }
        assert (await client.post(url, params=params, headers=admin_auth)).status_code == 409
        params["scheduled_at"] = (now + timedelta(hours=2)).isoformat()
        result = await client.post(url, params=params, headers=admin_auth)
        assert result.json()["status"] == "SCHEDULED"
        pub = await db.scalar(select(Publication))
        await deliver_publication(db, app.state.settings, pub.id, bot=bot)
        assert not bot.calls and pub.attempt_count == 0
        if change == "revision":
            record.version += 1
        elif change == "mode":
            chat.settings.publication_mode = "APPROVAL_REQUIRED"
        elif change == "severity":
            chat.settings.severity_filter = ["LOW"]
        elif change == "disabled":
            chat.enabled = False
        await db.commit()
        monkeypatch.setattr(publisher, "utcnow", lambda: now + timedelta(hours=3))
        await deliver_publication(db, app.state.settings, pub.id, bot=bot)
        assert pub.status == ("BLOCKED" if change else "SENT")
        assert len(bot.calls) == int(not change)


async def test_cancel_before_delivery(app, client, admin_auth):
    async with app.state.sessionmaker() as db:
        chat = _chat(-106, "cancel", [])
        db.add(chat)
        await db.flush()
        item = Publication(
            chat_id=chat.id,
            delivery_key="schedule",
            kind="VULNERABILITY_ALERT",
            payload={"scheduled_at": utcnow().isoformat()},
        )
        db.add(item)
        await db.commit()
        url = f"/api/v1/telegram/publications/{item.id}/cancel"
        assert (await client.post(url)).status_code == 403
        assert (await client.post(url, headers=admin_auth)).json()["status"] == "CANCELLED"
        assert (await client.post(url, headers=admin_auth)).status_code == 409
        bot = FakeBot()
        await deliver_publication(db, app.state.settings, item.id, bot=bot)
        assert not bot.calls


async def test_auto_update_while_waiting(app):
    async with app.state.sessionmaker() as db:
        chat = _chat(-108, "waiting", [])
        chat.settings.edit_updates = True
        db.add(chat)
        await _ingest(db, "CVE-2099-0117", 9, [])
        await db.commit()
        await _ingest(db, "CVE-2099-0117", 8, [], summary="new score")
        await db.commit()
        item = (await db.scalars(select(Publication))).one()
        assert item.payload["severity"] == "HIGH"
        assert not item.payload.get("edit_id")
        bot = FakeBot()
        await deliver_publication(db, app.state.settings, item.id, bot=bot)
        assert len(bot.calls) == 1 and "HIGH" in bot.calls[0]["text"]


def test_publication_range_labels():
    from app.services.intelligence_publications import (
        _chat_is_blocked,
        _explicitly_unaffected,
        _range_label,
    )
    from app.services.version_ranges import normalize_range

    def label(*ranges):
        return _range_label(
            SimpleNamespace(version_ranges=[SimpleNamespace(**normalize_range(r)) for r in ranges])
        )

    assert (
        label(
            {"status": "UNAFFECTED", "all_versions": True},
            {"all_versions": True},
            {"exact_versions": ["1", "2"]},
            {"last_affected": "3"},
            {"fixed": "4"},
        )
        == "все версии; точно: 1, 2; последняя уязвимая 3"
    )
    assert (
        label(
            {"start_including": "1", "end_excluding": "2"},
            {"start_excluding": "3", "end_including": "4"},
        )
        == "от 1 включительно; до 2 не включительно; после 3; до 4 включительно"
    )
    assert _explicitly_unaffected(SimpleNamespace(applicability_conditions={"vulnerable": False}))
    assert _chat_is_blocked(
        SimpleNamespace(blocked_until=utcnow().replace(tzinfo=None) + timedelta(days=1))
    )


async def test_manual_post_guardrails(app, client, admin_auth, monkeypatch):
    async with app.state.sessionmaker() as db:
        auto = _chat(-111, "automatic", [])
        review = _chat(-112, "approval", [], mode="APPROVAL_REQUIRED")
        filtered = _chat(-113, "excluded", [], severity=["LOW"])
        db.add_all([auto, review, filtered])
        setting = await db.scalar(
            select(SystemSetting).where(SystemSetting.key == "telegram.auto_first")
        )
        setting.value = False
        item = await _ingest(db, "CVE-2099-0288", 9, [])
        await db.commit()
        path = f"/api/v1/vulnerabilities/{item.id}/telegram"

        async def submit(chat, **kwargs):
            result = await client.post(
                path,
                params={"chat_id": str(chat.id), "version": item.version, **kwargs},
                headers=admin_auth,
            )
            return result.json()

        assert (await submit(auto, review_only=True))["code"] == "CHAT_CHANGED"
        assert (await submit(review, scheduled_at=(utcnow() + timedelta(days=1)).isoformat()))[
            "code"
        ] == "REVIEW_REQUIRED"
        assert (await submit(review))["status"] == "REVIEW"
        assert (await submit(filtered))["code"] == "CHAT_FILTER"
        monkeypatch.setattr(app.state.settings, "telegram_bot_token", "")
        assert (await submit(auto))["code"] == "BOT_MISSING"
        db.add(SystemSetting(key="telegram.publishing_enabled", value=False))
        await db.commit()
        assert (await client.get(path)).json() == []


async def test_digest_truncation_and_empty_day(app):
    from app.services.telegram_schedule import queue_digests

    async with app.state.sessionmaker() as db:
        now = utcnow()
        chat = _chat(-211, "digest", [])
        chat.settings.daily_at = "00:00"
        db.add(chat)
        await db.flush()
        await queue_digests(db, now)
        assert not await db.scalar(select(Publication))
        for n in range(27):
            db.add(
                Publication(
                    chat_id=chat.id,
                    delivery_key=str(n),
                    kind="VULNERABILITY_ALERT",
                    payload={"subject": f"test-{n}", "severity": "HIGH"},
                    status="SENT",
                    sent_at=now - timedelta(days=1),
                )
            )
        await db.flush()
        await queue_digests(db, now)
        digest = await db.scalar(select(Publication).where(Publication.kind == "DAILY_DIGEST"))
        assert digest.payload["text"].count("•") == 25
        assert "Ещё 2" in digest.payload["text"]


async def test_auto_refresh_skips_unchanged_and_missing_message(app):
    from app.services.intelligence_publications import render_vulnerability_alert

    async with app.state.sessionmaker() as db:
        chat = _chat(-212, "refresh", [])
        chat.settings.edit_updates = True
        db.add(chat)
        record = await _ingest(db, "CVE-2099-0440", 8, [])
        await db.commit()
        existing = await db.scalar(select(Publication))
        assert not await enqueue_vulnerability_notifications(db, record, first_seen=True)
        existing.status = "SENT"
        await db.commit()
        await _ingest(db, "CVE-2099-0440", 8, [], summary="Same canonical text")
        await _ingest(db, "CVE-2099-0440", 9, [], summary="Missing message ID")
        assert await db.scalar(select(func.count(Publication.id))) == 1
        record.canonical_summary = ""
        record.cve.published_at = utcnow()
        text = render_vulnerability_alert(record, [], [], "CRITICAL")
        assert "Дата публикации" in text and "Источники:" not in text
        post = render_vulnerability_alert(
            record, [], ["http://test.onion", "javascript:1"], "CRITICAL"
        )
        assert "Onion-ссылка · http://test.onion" in post and "javascript:" not in post


async def test_live_cve_first_only(app):
    async with app.state.sessionmaker() as db:
        chat = _chat(-33002, "Team", [], mode="LIVE_CVE", severity=["HIGH"], categories=["SMTP"])
        db.add(chat)
        await _ingest(db, "CVE-2099-4567", None, [])
        await _ingest(db, "CVE-2099-4567", 2.3, [], summary="Revised")
        await _ingest(db, "CVE-2099-4568", 2.3, [])
        await db.commit()
        posts = (await db.scalars(select(Publication))).all()
        assert len(posts) == 2
        bot = FakeBot()
        assert (
            await deliver_publication(db, app.state.settings, posts[0].id, bot=bot)
        ).status == "SENT"
        assert ">🔵 " in bot.calls[0]["text"]
        setting = await db.scalar(
            select(SystemSetting).where(SystemSetting.key == "telegram.auto_first")
        )
        setting.value = False
        await db.commit()
        assert (
            await deliver_publication(db, app.state.settings, posts[1].id, bot=bot)
        ).status == "BLOCKED"
        await _ingest(db, "CVE-2099-4569", None, [])
        assert await db.scalar(select(func.count()).select_from(Publication)) == 2


async def test_local_translation(monkeypatch):
    from app.services import translation as tr

    sample = "CVE-2099-1234\n🔵 Read files.\nFix version 2.0\nhttps://example.invalid\nИсточник"
    assert await tr.translate_post(sample, "") == sample
    tokenizer = SimpleNamespace(
        encode=lambda text, **kw: [text], decode=lambda pieces: "Чтение файлов."
    )
    engine = SimpleNamespace(translate_batch=lambda *a, **kw: [SimpleNamespace(hypotheses=[[]])])
    monkeypatch.setattr(tr, "model", lambda folder: (tokenizer, engine))
    translated = await tr.translate_post(sample, "fixture")
    assert (
        translated
        == sample.replace("Read files.", "Чтение файлов.") + "\n\nМашинный перевод · EN → RU"
    )
    assert await tr.translate_post(translated, "fixture") == translated


async def test_live_manual_no_score(app, client, admin_auth, monkeypatch):
    from app.services import publisher, translation

    bot = FakeBot()

    async def fake_send(self, **kwargs):
        return await bot.send_message(**kwargs)

    async def fake_translate(text, folder):
        return text.replace("Test text", "Тест")

    monkeypatch.setattr(publisher.Bot, "send_message", fake_send)
    monkeypatch.setattr(translation, "translate_post", fake_translate)
    async with app.state.sessionmaker() as db:
        record = await _ingest(db, "CVE-2099-4555", None, [])
        chat = _chat(-33003, "Team", [], mode="LIVE_CVE")
        db.add(chat)
        await db.commit()
        path = f"/api/v1/vulnerabilities/{record.id}/telegram"
        option = (await client.get(path)).json()[0]
        assert option["live"] and not option["review"]
        draft = option["text"].splitlines()[0] + "\n🔵 Test text"
        result = await client.post(path + "/translate", json={"draft": draft}, headers=admin_auth)
        assert result.json()["changed"]
        url = path + f"?chat_id={chat.id}&version={record.version}&review_only=false"
        body = {"draft": result.json()["text"]}
        assert (await client.post(url, json=body, headers=admin_auth)).json()["status"] == "SENT"
        assert (await client.post(url, json=body, headers=admin_auth)).json()["duplicate"]
        assert len(bot.calls) == 1 and ">🔵 Тест" in bot.calls[0]["text"]


async def test_automatic_cvss_notifications(app, monkeypatch):
    from app.services import translation

    async def fake_translate(text, folder):
        return text.replace("Original notice", "Переведённый текст")

    monkeypatch.setattr(app.state.settings, "translation_dir", "fixture")
    monkeypatch.setattr(translation, "translate_post", fake_translate)
    async with app.state.sessionmaker() as db:
        bot = FakeBot()
        chat = _chat(-33004, "News", [], mode="LIVE_CVE")
        chat.settings.edit_updates = True
        db.add(chat)

        async def update(score, summary):
            await _ingest(db, "CVE-2099-5555", score, [], summary=summary)
            await db.commit()
            return (
                await db.scalars(select(Publication).where(Publication.status == "PENDING"))
            ).all()

        async def send(post):
            assert (
                await deliver_publication(db, app.state.settings, post.id, bot=bot)
            ).status == "SENT"
            return bot.calls[-1]["text"]

        (first,) = await update(None, "Original notice")
        text = await send(first)
        assert "Новая уязвимость" in text and "Переведённый текст" in text
        (second,) = await update(7.1, "Score added")
        assert "Опубликована оценка" in await send(second)
        assert not await update(7.1, "Text only")
        (third,) = await update(8.0, "Score changed")
        (newest,) = await update(9.1, "Score changed again")
        assert third.id == newest.id
        assert "7.1 → 9.1" in (await send(newest)).replace("\\", "")
        assert len(bot.calls) == 3
        await update(6.2, "Temporary change")
        assert not await update(9.1, "Reverted")
        (fourth,) = await update(6.0, "Changed again")
        chat.settings.edit_updates = False
        await db.commit()
        assert (
            await deliver_publication(db, app.state.settings, fourth.id, bot=bot)
        ).status == "BLOCKED"


async def test_live_pending_score_and_short_text(app):
    from app.services.intelligence_publications import short_description

    assert len(short_description("word " * 200)) < 465
    assert "a" * 100 not in short_description("Example " + "a" * 150)
    async with app.state.sessionmaker() as db:
        chat = _chat(-33005, "News", [], mode="LIVE_CVE")
        chat.settings.edit_updates = True
        db.add(chat)
        await _ingest(db, "CVE-2099-5556", None, [])
        await _ingest(db, "CVE-2099-5556", 9.0, [], summary="New score")
        await db.commit()
        (post,) = (await db.scalars(select(Publication))).all()
        assert post.payload["event"] == "new"
        assert "9.0" in post.payload["text"]


def test_translation_preserves_version_context(monkeypatch):
    from app.services import translation as tr

    calls = []

    def capture(text, folder):
        calls.append(text)
        return text

    monkeypatch.setattr(tr, "translate_line", capture)
    text = "News\n🔵 Affected up to 2.32.0. See services.wordpress.activatePlugin and https://example.org/123"
    assert tr.translate(text, "fake") == text
    assert calls[0] == "🔵 Affected up to 2.32.0."
    assert all("services.wordpress" not in line and "https://" not in line for line in calls)


def test_bulletin_preserves_fix_and_removes_method_list():
    from app.services.intelligence_publications import short_description
    from app.services.translation import translate

    original = (
        "A vulnerability was identified in Example up to 2.1.3. "
        + "It affects "
        + "module.method/" * 12
        + ". "
        + "Such manipulation of the argument field leads to os command injection. "
        + "Other information. Upgrading to version 2.1.5 is capable of addressing this issue."
    )
    brief = short_description(original)
    assert "module.method" not in brief
    post = translate("CVE-2099-4567\n🔵 " + brief, "unused")
    assert "2.1.3" in post and "команды ОС" in post and "до версии 2.1.5" in post


async def test_priority_channel_batches_and_promotes(app):
    from app.services.hourly import HOURLY

    async with app.state.sessionmaker() as db:
        chat = _chat(-990000, "Team", [], mode="PRIORITY_CVE")
        chat.settings.edit_updates = True
        db.add(chat)
        for index, score in enumerate([None, 2.3, 6.9, 7.0, 9.8]):
            await _ingest(db, f"CVE-2099-660{index}", score, [])
        await db.commit()
        digest = await db.scalar(select(Publication).where(Publication.kind == HOURLY))
        assert len(digest.payload["entries"]) == 3
        assert await db.scalar(select(func.count(Publication.id))) == 3
        bot = FakeBot()
        assert (
            await deliver_publication(db, app.state.settings, digest.id, bot=bot)
        ).status == "PENDING"
        assert not bot.calls
        await _ingest(db, "CVE-2099-6600", 7.0, [], summary="rating added")
        await _ingest(db, "CVE-2099-6601", 4.5, [], summary="updated rating")
        await db.commit()
        await db.refresh(digest)
        assert len(digest.payload["entries"]) == 2
        assert "6600" not in digest.payload["text"]
        assert "4.5" in digest.payload["text"]
        assert await db.scalar(select(func.count(Publication.id))) == 4
        digest.next_attempt_at = utcnow() - timedelta(seconds=1)
        await db.commit()
        assert (
            await deliver_publication(db, app.state.settings, digest.id, bot=bot)
        ).status == "SENT"
        assert len(bot.calls) == 1
        assert "https://www.cve.org/CVERecord?id=CVE-2099-6601" in bot.calls[0]["text"]
        assert "CVE-2099-6600" not in bot.calls[0]["text"]


async def test_priority_brief_does_not_leak_english(app, monkeypatch):
    from app.services.translation import render_brief, translate

    raw = (
        "oc through 0.5.10 contains a cookie disclosure vulnerability "
        "that allows subdomain-controlling attackers to receive session cookies."
    )
    brief = render_brief(raw, "unused")
    assert "0.5.10" in brief and "сеансовые cookie" in brief and "through" not in brief
    sample = "Mail 3.1 before 3.5 contains an authorization bypass vulnerability in Mail."
    assert "обход" in translate("Bulletin\n🔵 " + sample, "unused", brief=True)
    async with app.state.sessionmaker() as db:
        monkeypatch.setattr(app.state.settings, "translation_dir", "")
        chat = _chat(-990008, "Team", [], mode="PRIORITY_CVE")
        db.add(chat)
        await _ingest(db, "CVE-2099-6690", 7.1, [], summary=raw)
        await db.commit()
        item = await db.scalar(select(Publication))
        bot = FakeBot()
        result = await deliver_publication(db, app.state.settings, item.id, bot=bot)
        assert result.status == "SENT"
        assert "первоисточнике" in bot.calls[0]["text"]
        assert "through" not in bot.calls[0]["text"]
        assert "Рекомендуем" not in bot.calls[0]["text"]
        assert not result.payload["translated"]


async def test_duplicate_ranges_within_one_source_batch(app):
    from app.models.intelligence import AffectedVersionRange

    async with app.state.sessionmaker() as db:
        product = {"vendor": "Example", "product": "Fixture"}
        first = {"status": "AFFECTED", "exact_versions": ["1"]}
        second = {"status": "AFFECTED", "exact_versions": ["2"]}
        products = [
            {**product, "version_ranges": [first, first]},
            {**product, "version_ranges": [first, second]},
        ]
        for _ in range(2):
            await _ingest(db, "CVE-2099-8801", 4, products)
            await db.commit()
            ranges = (await db.scalars(select(AffectedVersionRange))).all()
            assert sorted(row.exact_versions for row in ranges) == [["1"], ["2"]]


def test_alert_limits_and_empty_ranges():
    from app.models.intelligence import AffectedVersionRange
    from app.services.hourly import digest_text
    from app.services.intelligence_publications import _range_label, short_description

    assert (
        _range_label(SimpleNamespace(version_ranges=[AffectedVersionRange(status="AFFECTED")]))
        is None
    )
    assert short_description("Start. Next " + "word " * 100) == "Start."
    digest = digest_text(
        {f"CVE-2099-{n}": {"event": "new", "score": 4.2} for n in range(1000, 1300)}
    )
    assert "Ещё " in digest and len(digest) < 4000


async def test_manual_draft_constraints_and_non_cve(app, client, admin_auth):
    from app.core.errors import AppError
    from app.services.intelligence_publications import render_vulnerability_alert

    async with app.state.sessionmaker() as db:
        record = await _ingest(db, "CVE-2099-8712", 8.2, [])
        await db.commit()
        url = f"/api/v1/vulnerabilities/{record.id}/telegram/translate"
        assert (
            await client.post(url, json={"draft": "Test"}, headers=admin_auth)
        ).status_code == 409
        record.title = record.normalization_key + ": " + record.canonical_summary
        assert (
            render_vulnerability_alert(record, [], [], "HIGH").count(record.canonical_summary) == 1
        )
        chat = _chat(-998812, "English", [], mode="LIVE_CVE")
        chat.settings.language = "en"
        chat.settings.post_template = "{heading}\n{summary}"
        db.add(chat)
        await db.flush()
        with pytest.raises(AppError) as error:
            await enqueue_vulnerability_notifications(
                db, record, target=chat.id, actor=app.state.test_admin["id"], draft="🔵" * 2001
            )
        assert error.value.code == "POST_SIZE"
        posts = await enqueue_vulnerability_notifications(db, record, first_seen=True)
        assert len(posts) == 1 and "translate_ru" not in posts[0].payload
        assert "Новая уязвимость" not in posts[0].payload["text"]
        await db.commit()
        preview = await client.get(f"/api/v1/vulnerabilities/{record.id}/telegram")
        assert preview.json()[0]["delivery"] == {
            "status": "PENDING",
            "sent_at": None,
            "message_id": None,
        }
        source = await db.scalar(select(Source))
        await ingest_record(
            db,
            source,
            NormalizedRecord("GHSA-aaaa-bbbb-cccc", None, "Title", "Summary", None, None, None, {}),
        )
        assert await db.scalar(select(func.count(Publication.id))) == 1


async def test_hourly_rollover_and_score_drop(app, monkeypatch):
    from app.services import hourly

    now = utcnow().replace(minute=10)
    monkeypatch.setattr(hourly, "utcnow", lambda: now)
    async with app.state.sessionmaker() as db:
        chat = _chat(-998813, "News", [], mode=hourly.PRIORITY)
        chat.settings.edit_updates = True
        db.add(chat)
        await _ingest(db, "CVE-2099-8720", 8.2, [])
        await _ingest(db, "CVE-2099-8720", 4.0, [], summary="downgraded")
        await db.commit()
        individual = await db.scalar(select(Publication).where(Publication.kind != hourly.HOURLY))
        assert individual.status == "BLOCKED"
        now += timedelta(hours=1)
        await hourly.route_priority(
            db, chat, {"event": "score", "subject": "CVE-2099-8721"}, 5, None
        )
        payload = {"event": "score", "subject": "CVE-2099-8721"}
        assert await hourly.route_priority(db, chat, payload, 6, None)
        assert payload["event"] == "score"
        assert (
            await db.scalar(
                select(func.count(Publication.id)).where(Publication.kind == hourly.HOURLY)
            )
            == 2
        )


@pytest.mark.parametrize(
    ("mode", "kind", "payload", "reason"),
    [
        ("AUTOMATIC", "CVE_HOURLY", {}, "Hourly delivery disabled"),
        ("PRIORITY_CVE", "CVE_HOURLY", {"entries": {}}, "All CVEs moved"),
        ("AUTOMATIC", "VULNERABILITY_ALERT", {"live_cve": True}, "Chat mode changed"),
    ],
)
async def test_stale_queue_items(app, mode, kind, payload, reason):
    async with app.state.sessionmaker() as db:
        chat = _chat(-998814, "News", [], mode=mode)
        db.add(chat)
        await db.flush()
        item = Publication(
            chat_id=chat.id, kind=kind, payload=payload, delivery_key="stale", status="PENDING"
        )
        db.add(item)
        await db.commit()
        bot = FakeBot()
        result = await deliver_publication(db, app.state.settings, item.id, bot=bot)
        assert not bot.calls and result.status == "BLOCKED" and reason in result.last_error


async def test_brief_translation_with_onion_link(app, monkeypatch):
    async with app.state.sessionmaker() as db:
        monkeypatch.setattr(app.state.settings, "translation_dir", "fixture")
        chat = _chat(-998815, "News", [], mode="PRIORITY_CVE")
        db.add(chat)
        await _ingest(
            db,
            "CVE-2099-8722",
            8.5,
            [],
            summary="App before 3.4 contains a denial of service vulnerability.",
        )
        await db.commit()
        item = await db.scalar(select(Publication))
        item.payload = {**item.payload, "text": item.payload["text"] + "\nhttp://test.onion"}
        await db.commit()
        bot = FakeBot()
        await deliver_publication(db, app.state.settings, item.id, bot=bot)
        assert (
            bot.calls[0]["disable_web_page_preview"]
            and "отказ в обслуживании" in bot.calls[0]["text"]
        )


@pytest.mark.parametrize("mode", ["AUTOMATIC", "APPROVAL_REQUIRED"])
async def test_concurrent_inserts_keep_one_row(app, monkeypatch, mode):
    from app.models.moderation import ModerationItem

    async with app.state.sessionmaker() as db:
        chat = _chat(-998816, "News", [], mode=mode)
        db.add(chat)
        record = await _ingest(db, "CVE-2099-8723", 8.5, [])
        await db.commit()
        model = Publication if mode == "AUTOMATIC" else ModerationItem
        scalar = db.scalar

        # Reproduce the pre-insert read of a worker that has not yet seen the winner.
        async def stale_read(stmt, *args, **kwargs):
            if stmt.column_descriptions[0]["expr"] is model.id:
                return None
            return await scalar(stmt, *args, **kwargs)

        monkeypatch.setattr(db, "scalar", stale_read)
        assert not await enqueue_vulnerability_notifications(db, record, first_seen=True)
        assert await scalar(select(func.count(model.id))) == 1


@pytest.mark.parametrize("already_created", [True, False])
async def test_digest_conflicts_only_suppress_duplicate_keys(app, monkeypatch, already_created):
    from sqlalchemy.exc import IntegrityError

    from app.services.telegram_schedule import DIGEST, queue_digests

    async with app.state.sessionmaker() as db:
        now = utcnow()
        chat = _chat(-998817, "Digest", [])
        chat.settings.daily_at = "00:00"
        db.add(chat)
        await db.flush()
        db.add(
            Publication(
                chat_id=chat.id,
                delivery_key="old",
                kind="VULNERABILITY_ALERT",
                payload={"subject": "CVE-2099-8724"},
                status="SENT",
                sent_at=now - timedelta(days=1),
            )
        )
        await db.commit()
        scalar = db.scalar
        if already_created:
            await queue_digests(db, now)
            await db.commit()

            async def miss_first(stmt):
                monkeypatch.setattr(db, "scalar", scalar)
                return None

            monkeypatch.setattr(db, "scalar", miss_first)
            await queue_digests(db, now)
            assert (
                await scalar(select(func.count(Publication.id)).where(Publication.kind == DIGEST))
                == 1
            )
        else:

            async def fail_insert():
                raise IntegrityError("insert", {}, Exception("storage constraint"))

            monkeypatch.setattr(db, "flush", fail_insert)
            with pytest.raises(IntegrityError):
                await queue_digests(db, now)


async def test_hourly_net_changes_across_priority_threshold(app, monkeypatch):
    from app.services import hourly

    now = utcnow().replace(minute=15)
    monkeypatch.setattr(hourly, "utcnow", lambda: now)
    async with app.state.sessionmaker() as db:
        chat = _chat(-998814, "News", [], mode=hourly.PRIORITY)
        chat.settings.edit_updates = True
        db.add(chat)
        subject = "CVE-2099-8722"
        await _ingest(db, subject, 4.0, [])
        await db.commit()
        digest = await db.scalar(select(Publication).where(Publication.kind == hourly.HOURLY))
        digest.status = "SENT"
        await db.commit()
        now += timedelta(hours=1)

        async def change(score, summary):
            await _ingest(db, subject, score, [], summary=summary)
            await db.commit()

        await change(5.2, "increased")
        await change(6.5, "increased again")
        current = await db.scalar(select(Publication).where(Publication.status == "PENDING"))
        assert "4.0 → 6.5" in current.payload["text"]
        assert "Новых: 0 · Обновлений CVSS: 1" in current.payload["text"]
        await change(4.0, "reverted")
        await db.refresh(current)
        assert not current.payload["entries"]
        await change(6.2, "another increase")
        await change(7.1, "urgent")
        urgent = await db.scalar(select(Publication).where(Publication.kind != hourly.HOURLY))
        assert "4.0 → 7.1" in urgent.payload["text"]
        await change(4.0, "back to original")
        await db.refresh(urgent)
        assert urgent.status == "BLOCKED"
        await db.refresh(current)
        assert not current.payload["entries"]


def test_hourly_first_score_and_legacy_update():
    from app.services.hourly import digest_text

    text = digest_text(
        {
            "CVE-2099-8710": {"event": "score", "score": 5.1, "before": None},
            "CVE-2099-8711": {"event": "score", "score": 4.8},
        }
    )
    assert "Опубликован CVSS 5.1" in text
    assert "Обновление · CVSS 4.8" in text


async def test_lifecycle_tracks_later_fixes_and_hourly_preview(app):
    from app.services.chats import list_publications
    from app.services.statistics import lifecycle

    async with app.state.sessionmaker() as db:
        chat = _chat(-998815, "Preview", [], mode="PRIORITY_CVE")
        chat.settings.edit_updates = True
        db.add(chat)
        subject = "CVE-2099-8811"
        for n, score in enumerate((4.1, 5.2, 5.2, 6.1)):
            products = (
                [
                    {
                        "vendor": "Demo",
                        "product": "Mail",
                        "version_ranges": [
                            {
                                "version_scheme": "SEMVERS",
                                "introduced": "1.0.0",
                                "fixed": f"1.0.{n}",
                            }
                        ],
                    }
                ]
                if n
                else []
            )
            record = await _ingest(db, subject, score, products, summary=f"Revision {n}")
            await db.commit()
        events = await lifecycle(db, record.id)
        labels = [e["label"] for e in events]
        assert sum("Впервые получены сведения" in label for label in labels) == 1
        assert labels.count("Обновлены сведения об исправлениях") == 2
        assert "Изменены затронутые версии" in labels
        assert "Изменилась оценка CVSS · 5.2 → 6.1" in labels
        assert sum("Изменилась оценка" in label for label in labels) == 2
        assert (await list_publications(db))[0].hourly_preview is None
        preview = (await list_publications(db, chat_id=chat.id))[0].hourly_preview
        assert subject in preview and "6.1" in preview
        # Legacy records may not contain structured facts. Never infer a withdrawal.
        from app.models.intelligence import VulnerabilitySnapshot

        last = await db.scalar(
            select(VulnerabilitySnapshot).order_by(VulnerabilitySnapshot.revision.desc())
        )
        db.add(
            VulnerabilitySnapshot(
                vulnerability_id=record.id,
                source_item_id=last.source_item_id,
                revision=last.revision + 1,
                content_hash="f" * 64,
                snapshot_json={"facts": {}},
            )
        )
        await db.flush()
        assert await lifecycle(db, record.id) == events
