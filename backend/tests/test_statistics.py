from datetime import timedelta

import pytest
from sqlalchemy import select

from app.connectors.builtin import CISAConnector
from app.models.base import utcnow
from app.models.intelligence import Source, SourceFetchHistory, SourceItem, Vulnerability
from app.services.intelligence import ingest_record
from app.services.post_template import render_template, validate_template


async def test_analytics(app, client, admin_auth):
    async with app.state.sessionmaker() as db:
        source = Source(name="KEV", type="CISA_KEV", base_url="https://example.org")
        db.add(source)
        await db.flush()
        for n in range(3):
            record = CISAConnector().normalize(
                {"cveID": f"CVE-2025-100{n}", "product": "Exchange", "dateAdded": "2025-02-01"}
            )
            await ingest_record(db, source, record)
        records = list(
            await db.scalars(select(Vulnerability).order_by(Vulnerability.normalization_key))
        )
        records[0].cve.cvss_score = 9.2
        records[2].first_seen_at = utcnow() - timedelta(days=40)
        for item in await db.scalars(select(SourceItem)):
            item.canonical_url = "https://example.org/advisory/123"
        for status in ["SUCCEEDED", "FAILED"]:
            db.add(
                SourceFetchHistory(
                    source_id=source.id,
                    status=status,
                    finished_at=utcnow(),
                    items_received=5,
                    duration_ms=99,
                )
            )
        await db.commit()
        path = "/api/v1/analytics/heatmap?days=7&tag=exchange"
        data = (await client.get(path)).json()
        assert len(data["days"]) == 7
        assert {c["band"]: c["count"] for c in data["cells"]} == {"critical": 1, "none": 1}
        sample = await client.get(
            path + "&minimum=9&unknown=false&cell=" + data["days"][-1] + "/critical"
        )
        assert sample.json()["sample"] == ["CVE-2025-1000"]
        assert len(sample.json()["cells"]) == 1
        assert not (await client.get(path + "&tag=Other")).json()["cells"]
        assert (await client.get(path + "&minimum=8&maximum=4")).status_code == 422
        source = (await client.get("/api/v1/analytics/quality")).json()["sources"][0]
        assert source["failed"] == source["succeeded"] == 1
        assert source["duration_ms"] == 99 and source["received"] == 5
        feed = (await client.get("/api/v1/vulnerabilities?q=1000")).json()["items"]
        assert source["base_url"] == "https://example.org"
        assert feed[0]["source_links"][0]["url"] == "https://example.org/advisory/123"
        assert feed[0]["possible_duplicates"] == ["CVE-2025-1001", "CVE-2025-1002"]
        events = (await client.get(f"/api/v1/vulnerabilities/{records[0].id}/lifecycle")).json()
        assert events[0]["label"] == "Добавлено в CISA KEV"
        assert events[0]["day"] == "2025-02-01"
        assert events[1]["scope"] == "internal"
        assert all(e["gap_seconds"] is None for e in events)


def test_template():
    template = validate_template("{heading}\n{summary}\n#SOC")
    assert render_template(template, {"heading": "ID", "summary": "{title}"}) == "ID\n{title}\n#SOC"
    for bad in ["{title}", "{heading}\n{bogus}", "{heading}\n{heading}"]:
        with pytest.raises(ValueError):
            validate_template(bad)


@pytest.mark.parametrize("started", [True, False])
async def test_source_availability(app, client, admin_auth, started):
    from app.models.intelligence import SourceHealth

    async with app.state.sessionmaker() as db:
        for i, state in enumerate(["FRESH", "DISABLED", "NO_SUCCESS", "STALE", "ERROR", "RUNNING"]):
            s = Source(name=state, type=str(i), enabled=i != 1, base_url="https://example.org")
            if i != 2:
                s.health = SourceHealth(
                    status=state if i >= 4 else "HEALTHY",
                    last_started_at=utcnow() if started else None,
                    last_success_at=utcnow() - timedelta(days=1 if i == 3 else 0),
                )
            db.add(s)
            await db.flush()
            if i == 4:
                for status in ["SUCCEEDED", "FAILED", "FAILED"]:
                    db.add(SourceFetchHistory(source_id=s.id, status=status, finished_at=utcnow()))
        await db.commit()
        response = (await client.get("/api/v1/analytics/availability?days=7")).json()
        assert len(response["sources"]) == 6
        for row in response["sources"]:
            assert row["name"] == row["state"]
            assert len(row["daily"]) == 7
            assert row["daily"][-1] == ([1, 2] if row["name"] == "ERROR" else [0, 0])


async def test_reports_require_session(client):
    assert (await client.get("/api/v1/analytics/availability")).status_code == 401
    assert (
        await client.get("/api/v1/analytics/new-records", params={"since": utcnow().isoformat()})
    ).status_code == 401


async def test_report_cache():
    import asyncio

    from app.services.report_cache import ReportCache

    now = [0]
    cache = ReportCache(capacity=2, clock=lambda: now[0])
    calls = []

    async def load():
        calls.append(True)
        await asyncio.sleep(0)
        return len(calls)

    assert await asyncio.gather(*(cache.get("a", load) for _ in range(10))) == [1] * 10
    now[0] = 30
    assert await cache.get("a", load) == 2
    assert await cache.get("b", load) == 3
    assert await cache.get("a", load, refresh=True) == 4
    assert await cache.get("c", load) == 5
    assert await cache.get("b", load) == 6


async def test_manual_refresh_and_feed_modes(app, client, admin_auth):
    path = "/api/v1/analytics/heatmap"
    assert (await client.get(path)).json()["cells"] == []
    async with app.state.sessionmaker() as db:
        db.add(
            Vulnerability(
                title="Mail gateway =test",
                canonical_summary="service patch",
                normalization_key="CVE-2099-1111",
            )
        )
        await db.commit()
    assert (await client.get(path)).json()["cells"] == []
    assert (await client.get(path + "?refresh=true")).json()["cells"][0]["count"] == 1
    assert (await client.get(path)).json()["cells"][0]["count"] == 1
    for term, total in [
        ("words:patch mail", 1),
        ("words:mail absent", 0),
        ("=cve-2099-1111", 1),
        ("=CVE-2099-11", 0),
        ("literal:=test", 1),
        ("words:%", 0),
    ]:
        response = await client.get("/api/v1/vulnerabilities", params={"q": term})
        assert response.json()["total"] == total


async def test_sample_outside_window_and_duplicate_limits(app):
    from app.services.statistics import heatmap, lifecycle, possible_duplicates

    async with app.state.sessionmaker() as db:
        src = Source(name="Fixture", type="CISA_KEV", base_url="https://example.org")
        db.add(src)
        await db.flush()
        for n in range(7):
            row = CISAConnector().normalize(
                {"cveID": f"CVE-2025-200{n}", "dateAdded": "2025-02-01"}
            )
            row.url = "https://example.org/advisory/1"
            await ingest_record(db, src, row)
        row.external_id = "alternative-id"
        await ingest_record(db, src, row)
        await db.commit()
        vid = await db.scalar(
            select(Vulnerability.id).where(Vulnerability.normalization_key == row.cve_id)
        )
        assert len((await possible_duplicates(db, [vid]))[vid]) == 5
        assert (
            len(
                [
                    e
                    for e in await lifecycle(db, vid)
                    if e["source"] == "CISA_KEV" and "Добавлено" in e["label"]
                ]
            )
            == 1
        )
        assert not (await heatmap(db, 7, [], 0, 10, True, "2000-01-01/critical"))["sample"]


@pytest.mark.parametrize("symbol", ["я", "🔵"])
def test_long_description_fits_telegram(symbol):
    result = render_template("{summary}", {"summary": symbol * 4300})
    assert len(result.encode("utf-16-le")) <= 8000 and "Полное описание" in result
