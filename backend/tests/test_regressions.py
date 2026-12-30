import pytest
from sqlalchemy import func, select

from app.connectors.builtin import CONNECTORS, CISAConnector, ConnectorError, FetchResult
from app.models.intelligence import SourceFetchHistory, SourceItem, Vulnerability
from app.schemas.intelligence import SourceCreate, SourceUpdate
from app.services.intelligence import create_source, ingest_record, sync_source, update_source


async def seed(db, app):
    return await create_source(
        db,
        app.state.settings,
        SourceCreate(name="KEV", type="CISA_KEV"),
        app.state.test_admin["id"],
    )


async def test_literal_search(app, client, admin_auth):
    async with app.state.sessionmaker() as db:
        source = await seed(db, app)
        for n, title in enumerate(["Test_a 10%", "TestZa 100"]):
            record = CISAConnector().normalize(
                {"cveID": f"CVE-2025-901{n}", "shortDescription": title}
            )
            await ingest_record(db, source, record)
        await db.commit()
    for path in ["vulnerabilities", f"sources/{source.id}/items"]:
        for term in ["10%", "test_a"]:
            response = await client.get("/api/v1/" + path, params={"q": term}, headers=admin_auth)
            assert response.json()["total"] == 1


@pytest.mark.parametrize("scenario", ["rollback", "service_error", "new_config"])
async def test_sync_failure_is_consistent(scenario, app, monkeypatch):
    async def download(client, config, checkpoint):
        if scenario == "service_error":
            raise ConnectorError("Unavailable", 503)
        records = [CISAConnector().normalize({"cveID": "CVE-2026-8001"})]
        if scenario == "rollback":
            records.append(None)
        else:
            async with app.state.sessionmaker() as other:
                await update_source(
                    other,
                    app.state.settings,
                    source.id,
                    SourceUpdate(config={"use_tor": False}),
                    app.state.test_admin["id"],
                )
        return FetchResult(records, 200, checkpoint={"etag": "obsolete"})

    monkeypatch.setattr(CONNECTORS["CISA_KEV"], "fetch", download)
    async with app.state.sessionmaker() as db:
        source = await seed(db, app)
        result = await sync_source(db, app.state.settings, source.id)
        history = await db.scalar(select(SourceFetchHistory))
        assert result.status == history.status == "FAILED"
        assert result.items_created == history.items_created == 0
        assert history.items_updated == 0
        assert history.http_status == (503 if scenario == "service_error" else 200)
        assert not source.health.checkpoint
        for model in (SourceItem, Vulnerability):
            assert await db.scalar(select(func.count()).select_from(model)) == 0


async def test_null_source_patch(client, app, admin_auth):
    async with app.state.sessionmaker() as db:
        source = await seed(db, app)
    url = f"/api/v1/sources/{source.id}"
    response = await client.patch(url, json={"name": None}, headers=admin_auth)
    assert response.status_code == 422
    assert (await client.get(url)).json()["name"] == "KEV"


async def test_removed_source_discards_pending_response(app, monkeypatch):
    from app.services.intelligence import delete_source

    async def download(client, config, checkpoint):
        async with app.state.sessionmaker() as other:
            await delete_source(other, key, app.state.test_admin["id"], "Remove unused source")
        return FetchResult([], 200)

    monkeypatch.setattr(CONNECTORS["CISA_KEV"], "fetch", download)
    async with app.state.sessionmaker() as db:
        source = await seed(db, app)
        key = source.id
        result = await sync_source(db, app.state.settings, key)
        assert result.status == "FAILED" and "удалён" in result.error
        assert not await db.scalar(select(SourceFetchHistory))


async def test_audit_same_timestamp_pages(app, client, admin_auth):
    from app.models.base import utcnow
    from app.models.system import AuditLog

    stamp = utcnow()
    async with app.state.sessionmaker() as db:
        for index in range(3):
            db.add(
                AuditLog(
                    action="stix.review",
                    actor_type="SYSTEM",
                    target_type="stix",
                    target_id=str(index),
                    created_at=stamp,
                )
            )
        await db.commit()
    pages = []
    for offset in (0, 2):
        response = await client.get(
            "/api/v1/audit", params={"limit": 2, "offset": offset, "action": "stix.review"}
        )
        assert response.status_code == 200
        pages.extend(item["id"] for item in response.json())
    assert len(set(pages)) == 3 and pages == sorted(pages, reverse=True)


async def test_concurrent_sync_and_expired_response(app, monkeypatch):
    from datetime import timedelta

    from app.models.base import utcnow
    from app.models.intelligence import SourceHealth

    results = []

    async def download(client, config, checkpoint):
        if results:
            return FetchResult([], 200, checkpoint={"etag": "new"})
        async with app.state.sessionmaker() as other:
            busy = await sync_source(other, app.state.settings, key)
            results.append(busy.status)
            health = await other.scalar(select(SourceHealth))
            health.last_started_at = utcnow() - timedelta(minutes=11)
            await other.commit()
            replacement = await sync_source(other, app.state.settings, key)
            results.append(replacement.status)
        return FetchResult([], 200, checkpoint={"etag": "old"})

    monkeypatch.setattr(CONNECTORS["CISA_KEV"], "fetch", download)
    async with app.state.sessionmaker() as db:
        source = await seed(db, app)
        key = source.id
        result = await sync_source(db, app.state.settings, key)
        assert results == ["SKIPPED", "SUCCEEDED"]
        assert result.status == "FAILED"
        assert await db.scalar(select(SourceHealth.checkpoint)) == {"etag": "new"}
        skipped = await sync_source(db, app.state.settings, key, scheduled=True)
        assert skipped.status == "SKIPPED"
