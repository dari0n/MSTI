"""Small deterministic regressions run in CI without external network access."""

import asyncio

from sqlalchemy import event, select, update

from app.connectors.builtin import CONNECTORS, CISAConnector, ConnectorError, FetchResult
from app.models.base import utcnow
from app.models.intelligence import SourceHealth
from app.schemas.intelligence import SourceCreate
from app.services.intelligence import create_source, dispatch_due_sources, ingest_record


async def test_partial_outage_and_recovery(app, monkeypatch):
    unavailable = {"NVD_CVE", "OSV", "CISA_KEV"}
    barrier = asyncio.Barrier(len(CONNECTORS))

    def fixture(kind):
        async def download(client, config, checkpoint):
            await asyncio.wait_for(barrier.wait(), 5)
            if kind in unavailable:
                raise ConnectorError("offline", 503)
            return FetchResult([], 200)

        return download

    async with app.state.sessionmaker() as db:
        for kind, connector in CONNECTORS.items():
            monkeypatch.setattr(connector, "fetch", fixture(kind))
            await create_source(
                db,
                app.state.settings,
                SourceCreate(name=kind, type=kind),
                app.state.test_admin["id"],
            )

        for failures in (3, 0):
            await db.execute(update(SourceHealth).values(next_run_at=utcnow()))
            await db.commit()
            assert await dispatch_due_sources(db, app.state.settings) == len(CONNECTORS)
            rows = (
                await db.execute(select(SourceHealth.status, SourceHealth.consecutive_failures))
            ).all()
            assert rows.count(("ERROR", 1)) == failures
            assert rows.count(("HEALTHY", 0)) == len(CONNECTORS) - failures
            unavailable.clear()


async def test_feed_query_count_does_not_scale_with_page_size(app, client, admin_auth):
    async with app.state.sessionmaker() as db:
        source = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="KEV", type="CISA_KEV"),
            app.state.test_admin["id"],
        )
        for n in range(12):
            record = CISAConnector().normalize(dict(cveID=f"CVE-2099-{1000 + n}"))
            await ingest_record(db, source, record)
        await db.commit()
    queries = []

    @event.listens_for(app.state.engine.sync_engine, "before_cursor_execute")
    def count(conn, cursor, statement, *args):
        queries.append(statement)

    counts = []
    for limit in [1, 12]:
        queries.clear()
        result = await client.get("/api/v1/vulnerabilities", params={"limit": limit})
        assert result.status_code == 200
        items = result.json()["items"]
        assert len(items) == limit
        for item in items:
            assert item["cve_id"] in item["source_links"][0]["url"]
        counts.append(len(queries))
    assert counts[0] == counts[1]


async def test_literal_fragment_and_tag_lookup(app, client, admin_auth):
    from app.models.intelligence import CVERecord, Vulnerability, VulnerabilityTag

    async with app.state.sessionmaker() as db:
        item = Vulnerability(
            title="CVE-2099-1234 mail_50%", normalization_key="other", canonical_summary="a/b"
        )
        db.add_all([item, Vulnerability(title="mailZ500", normalization_key="control")])
        await db.flush()
        db.add(CVERecord(vulnerability_id=item.id, cve_id="CVE-2099-1234"))
        for origin in ["manual", "feed"]:
            db.add(
                VulnerabilityTag(vulnerability_id=item.id, origin=origin, key="mail", label="Mail")
            )
        await db.commit()
    for term in ["%", "_", "a/b", "099-12", "OTHER", "mail_5"]:
        result = await client.get("/api/v1/vulnerabilities", params={"q": term})
        assert result.json()["total"] == 1
        assert result.json()["items"][0]["id"] == str(item.id)
    tagged = await client.get("/api/v1/vulnerabilities", params={"tag": "Mail", "q": "1234"})
    assert tagged.json()["total"] == 1
    async with app.state.engine.connect() as conn:
        plan = await conn.exec_driver_sql(
            "EXPLAIN QUERY PLAN SELECT vulnerability_id FROM vulnerability_tags WHERE key=?",
            ("mail",),
        )
        assert any("COVERING INDEX ix_vulnerability_tags_lookup" in row[-1] for row in plan)
