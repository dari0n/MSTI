from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.connectors.builtin import CONNECTORS, ConnectorError, FetchResult
from app.core.errors import AppError
from app.models.base import utcnow
from app.models.intelligence import Source, SourceHealth, Vulnerability
from app.models.telegram import Publication, TelegramChat
from app.services import enrichment as en
from app.services.intelligence import ingest_record, sync_source
from app.services.statistics import lifecycle

CVE = "CVE-2099-12345"
NVD = {
    "id": CVE,
    "published": "2026-12-07T19:17:39",
    "lastModified": "2026-12-08T05:18:57",
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.3}}]},
    "references": [
        {"url": "https://example.org/fix", "tags": ["Patch"]},
        {"url": "https://example.org/fix", "tags": ["Patch"]},
        {"url": "https://example.org/other"},
    ],
}
KEV = {"cveID": CVE, "dateAdded": "2026-12-07", "dueDate": "2026-12-10"}


async def prepare(db):
    a = Source(name="CISA", type="CISA_KEV", base_url="https://example.org")
    b = Source(name="NVD", type="NVD_CVE", base_url="https://example.org", health=SourceHealth())
    db.add_all([a, b])
    await db.flush()
    await ingest_record(db, a, CONNECTORS[a.type].normalize(KEV))
    await db.commit()
    return b, await db.scalar(select(Vulnerability.id))


async def test_enrich_archive_and_dates(app, monkeypatch, client, admin_auth):
    fetch = AsyncMock(
        return_value=({"vulnerabilities": [{"cve": NVD}, {"cve": {"id": "other"}}]}, 200, {})
    )
    monkeypatch.setattr(en, "fetch_json", fetch)
    monkeypatch.setattr(
        CONNECTORS["NVD_CVE"],
        "fetch",
        AsyncMock(return_value=FetchResult([], 200, checkpoint={"window_start": "abc"})),
    )
    async with app.state.sessionmaker() as db:
        nvd, vid = await prepare(db)
        assert await en.missing(db, nvd.id, "CVE-2000-1234") == []
        assert await en.lookup(None, {}, ["bad"]) == []
        assert (
            await en.supplement(
                db, nvd, None, {}, FetchResult([], 200, checkpoint={"next_cursor": 42})
            )
            == []
        )
        notify = AsyncMock()
        monkeypatch.setattr(
            "app.services.intelligence_publications.enqueue_vulnerability_notifications", notify
        )
        outcome = await sync_source(db, app.state.settings, nvd.id)
        assert outcome.items_created == 1
        assert fetch.call_args.kwargs["params"] == {"cveIds": CVE}
        assert nvd.health.checkpoint["window_start"] == "abc"
        assert not await en.attach(db, nvd, CONNECTORS["NVD_CVE"].normalize(NVD))
        assert not await en.attach(
            db, nvd, CONNECTORS["NVD_CVE"].normalize({"id": "CVE-2099-6789"})
        )
        assert not await en.supplement(db, nvd, None, {}, FetchResult([], 200, checkpoint={}))
        notify.assert_not_awaited()
        chat = TelegramChat(title="Example", telegram_chat_id=-1000000)
        db.add(chat)
        await db.flush()
        db.add(
            Publication(
                chat_id=chat.id,
                status="SENT",
                sent_at=utcnow(),
                delivery_key="sent",
                payload={"vulnerability_id": str(vid)},
            )
        )
        await db.commit()
        assert not any(e["label"] == "Отправлено в Telegram" for e in await lifecycle(db, vid))
        events = await lifecycle(db, vid, publications=True)
        assert any(e["label"] == "Отправлено в Telegram" for e in events)
        assert [e["day"] for e in events if e["day"]] == ["2026-12-07", "2026-12-10"]
        assert len(next(e for e in events if e["source"] == "NVD_CVE" and e["links"])["links"]) == 1
        assert all(e["gap_seconds"] is None for e in events)
        assert (await client.get(f"/api/v1/vulnerabilities/{vid}", headers=admin_auth)).json()[
            "cvss_score"
        ] == 9.3


async def test_optional_context(app, monkeypatch, client, admin_auth):
    async with app.state.sessionmaker() as db:
        nvd, vid = await prepare(db)
        assert await en.context_series(db, uuid4(), app.state.settings, "epss") == []
        fetch = AsyncMock(
            return_value=(
                {
                    "data": [
                        {"cve": "wrong"},
                        {
                            "cve": CVE,
                            "date": "2026-12-28",
                            "epss": "0.21",
                            "time-series": [{"date": "2026-12-27", "epss": "0.12"}, {"epss": "5"}],
                        },
                    ]
                },
                200,
                {},
            )
        )
        monkeypatch.setattr(en, "fetch_json", fetch)
        path = f"/api/v1/vulnerabilities/{vid}/context/"
        response = await client.get(path + "epss", headers=admin_auth)
        assert [v["score"] for v in response.json()] == [0.12, 0.21]
        fetch.return_value = (
            {
                "dataType": "CVE_RECORD",
                "cveMetadata": {
                    "cveId": CVE,
                    "state": "PUBLISHED",
                    "datePublished": "2026-12-07T12:00:00Z",
                },
                "containers": {"cna": {"datePublic": "2026-12-06T12:00:00Z"}},
            },
            200,
            {},
        )
        assert len((await client.get(path + "cve", headers=admin_auth)).json()) == 2
        fetch.side_effect = ConnectorError("offline")
        with pytest.raises(AppError):
            await en.context_series(db, vid, app.state.settings, "epss")
        assert not await en.supplement(
            db, nvd, None, {"api_key": "demo"}, FetchResult([], 200, checkpoint={})
        )
        monkeypatch.setattr(
            CONNECTORS["NVD_CVE"],
            "fetch",
            AsyncMock(return_value=FetchResult([], 200, checkpoint={"window_start": "abc"})),
        )
        monkeypatch.setattr(
            en, "lookup", AsyncMock(return_value=[CONNECTORS["NVD_CVE"].normalize(NVD)])
        )
        monkeypatch.setattr(en, "attach", AsyncMock(side_effect=ValueError("bad record")))
        assert (await sync_source(db, app.state.settings, nvd.id)).status == "SUCCEEDED"
