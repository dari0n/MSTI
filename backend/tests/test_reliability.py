from datetime import timedelta

from sqlalchemy import func, select

from app.connectors.builtin import CONNECTORS, NormalizedRecord
from app.models import (
    ModerationItem,
    Publication,
    SystemSetting,
    TelegramChat,
    TelegramChatSettings,
)
from app.models.base import utcnow
from app.models.intelligence import (
    Favorite,
    Source,
    Vulnerability,
    VulnerabilityTag,
)
from app.services import evidence, hourly
from app.services.intelligence import get_vulnerability, ingest_record
from app.services.publisher import deliver_publication

CVE = "CVE-2099-9001"
GHSA = "GHSA-XXXX-YYYY-ZZZZ"


def record(tag, score=None, cve=CVE, ext=None, status=None):
    return NormalizedRecord(
        ext or cve,
        cve,
        tag,
        tag,
        None,
        None,
        None,
        {"revision": tag},
        score,
        "3.1",
        None,
        "vendor",
        status,
    )


def source(kind):
    return Source(type=kind, name=kind, base_url="https://example.invalid")


def chat(number):
    return TelegramChat(
        title="Test",
        telegram_chat_id=number,
        enabled=True,
        settings=TelegramChatSettings(publication_mode=hourly.PRIORITY, edit_updates=True),
    )


def test_authority():
    raw = {
        "id": CVE,
        "metrics": {
            "other": [],
            "cvssMetricV31": [
                {"type": role, "source": name, "cvssData": {"baseScore": n}}
                for role, name, n in [("Secondary", "a", 5.5), ("Primary", "b", 9.8)]
            ],
        },
    }
    nvd = evidence.legacy({"source_type": "NVD_CVE", "raw": raw})
    assert CONNECTORS["NVD_CVE"].normalize(raw).cvss_score == 9.8
    assert not evidence.legacy({"source_type": "OLD"})["scores"]
    cna = record("cna")
    cna.raw = {
        "containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 6}, "other": "text"}]}}
    }
    now = utcnow()
    rows = [(nvd, now, now), (evidence.statement("CVE_ORG", cna), now - timedelta(days=1), None)]
    fields, scores = evidence.resolve(rows)
    assert [a["score"] for a in scores] == [9.8, 6, 5.5]
    assert fields["published_at"] == now - timedelta(days=1)
    assert evidence.resolve(rows[::-1]) == (fields, scores)
    older = {**scores[0], "version": "2.0"}
    assert min([older, scores[-1]], key=evidence.ranking) == scores[-1]


async def test_merge_preserves_analyst_data(app):
    async with app.state.sessionmaker() as db:
        nvd, github = source("NVD_CVE"), source("GITHUB_ADVISORIES")
        team = chat(-100)
        db.add_all([nvd, github, team])
        await db.flush()
        await ingest_record(db, github, record("gh", 4, None, GHSA), notify=False)
        await ingest_record(db, nvd, record("nvd", 9), notify=False)
        old = await db.scalar(select(Vulnerability).where(Vulnerability.normalization_key == GHSA))
        new = await db.scalar(select(Vulnerability).where(Vulnerability.normalization_key == CVE))
        uid = app.state.test_admin["id"]
        db.add(Favorite(user_id=uid, vulnerability_id=old.id, seen_version=1))
        for v in (old, new):
            db.add(VulnerabilityTag(vulnerability_id=v.id, key="owa", label="OWA", origin="manual"))
        db.add(VulnerabilityTag(vulnerability_id=old.id, key="mail", label="Mail", origin="manual"))
        for status, rev in (("PENDING", 1), ("APPROVED", 0)):
            db.add(
                ModerationItem(
                    chat_id=team.id,
                    vulnerability_id=old.id,
                    vulnerability_revision=rev,
                    title="x",
                    subject=GHSA,
                    reason_code="TEST",
                    payload={},
                    status=status,
                )
            )
            db.add(
                Publication(
                    chat_id=team.id,
                    delivery_key=status,
                    status="PENDING" if rev else "SENT",
                    payload={"vulnerability_id": str(old.id)},
                )
            )
        await db.flush()
        await ingest_record(db, github, record("linked", 4, CVE, GHSA), notify=False)
        await db.commit()
        detail = await get_vulnerability(db, new.id)
        assert detail["snapshots_count"] == 3 and detail["cvss_score"] == 9
        assert {t["key"] for t in detail["tags"]} == {"owa", "mail"}
        assert await db.get(Favorite, (uid, new.id))
        assert await db.scalar(select(func.count(Vulnerability.id))) == 1
        assert set(await db.scalars(select(Publication.status))) == {"BLOCKED", "SENT"}
        assert set(await db.scalars(select(ModerationItem.status))) == {"ARCHIVED", "APPROVED"}


async def test_retraction_and_pending_refresh(app):
    async with app.state.sessionmaker() as db:
        src = source("NVD_CVE")
        team = chat(-101)
        db.add_all([src, team, SystemSetting(key="telegram.auto_first", value=True)])
        await db.flush()
        await ingest_record(db, src, record("new", 5))
        digest = await db.scalar(select(Publication))
        assert digest.payload["entries"][CVE]["score"] == 5
        db.add(chat(-102))
        await ingest_record(db, src, record("enriched", 9), notify=False)
        assert not digest.payload["entries"]
        post = (
            await db.scalars(select(Publication).where(Publication.kind != hourly.HOURLY))
        ).one()
        assert post.payload["score"] == 9
        await ingest_record(db, src, record("duplicate", status="Rejected"))
        assert post.status == "BLOCKED"
        v = await db.scalar(select(Vulnerability))
        assert v.cve.cve_status == "DUPLICATE" and v.cve.cvss_score is None
        post.status = "PENDING"
        await db.commit()
        assert (
            await deliver_publication(db, app.state.settings, post.id, bot=object())
        ).status == "BLOCKED"
        digest.payload = {"entries": {CVE: {"event": "new", "score": 2}}}
        assert not await hourly.refresh_digest(db, digest, True)
        await ingest_record(db, src, record("other", 4, cve="CVE-2099-9002"))
        await ingest_record(db, src, record("gone", cve="CVE-2099-9002", status="WITHDRAWN"))
        assert not digest.payload["entries"]
        old = record("ancient", 10, cve="CVE-2099-9003")
        old.published_at = utcnow() - timedelta(days=30)
        await ingest_record(db, src, old)
        assert (
            await db.scalar(
                select(func.count(Publication.id)).where(Publication.kind != hourly.HOURLY)
            )
            == 1
        )


async def test_recheck_after_translation(app, monkeypatch):
    from app.services import translation
    from app.services.statistics import lifecycle

    async with app.state.sessionmaker() as db:
        team = chat(-107)
        team.settings.language = "ru"
        src = source("NVD_CVE")
        db.add_all([src, team, SystemSetting(key="telegram.auto_first", value=True)])
        await db.flush()
        first = record("new", 9)
        first.products = [{"product": "Removed", "version_ranges": [{"all_versions": True}]}]
        await ingest_record(db, src, first)
        await db.commit()
        v = await db.scalar(select(Vulnerability))
        post = await db.scalar(select(Publication))

        async def revised(text, *args, **kwargs):
            async with app.state.sessionmaker() as other:
                await ingest_record(
                    other, await other.get(Source, src.id), record("gone", status="Rejected")
                )
                await other.commit()
            return text

        monkeypatch.setattr(translation, "translate_post", revised)
        assert (
            await deliver_publication(db, app.state.settings, post.id, bot=object())
        ).last_error == "Card changed during delivery"
        assert any("Rejected" in e["label"] for e in await lifecycle(db, v.id))
        assert not (await get_vulnerability(db, v.id))["affected_products"]


def test_github_offers_both_scales():
    v3 = {"vector_string": "CVSS:3.1/AV:N", "score": 7}
    v4 = {"vector_string": "CVSS:4.0/AV:N", "score": 8}
    data = {"ghsa_id": GHSA, "cvss": v3, "cvss_severities": {"cvss_v4": v4, "cvss_v3": v3}}
    kind = "GITHUB_ADVISORIES"
    assert len(evidence.statement(kind, CONNECTORS[kind].normalize(data))["scores"]) == 2
    data["withdrawn_at"] = "2026-01-01"
    assert CONNECTORS[kind].normalize(data).cve_status == "WITHDRAWN"
