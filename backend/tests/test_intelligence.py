from copy import deepcopy
from datetime import timedelta

from sqlalchemy import func, select

from app.connectors.builtin import CISAConnector, NVDConnector, OSVConnector
from app.models.base import utcnow
from app.models.intelligence import (
    AffectedProduct,
    Source,
    SourceItem,
    Vulnerability,
    VulnerabilitySnapshot,
)
from app.schemas.intelligence import SourceCreate
from app.services.intelligence import create_source, dispatch_due_sources, ingest_record

KEV_RECORD = {
    "cveID": "CVE-2024-3094",
    "vendorProject": "Tukaani",
    "product": "XZ Utils",
    "vulnerabilityName": "XZ Utils backdoor",
    "dateAdded": "2024-03-29",
    "shortDescription": "Malicious code in XZ Utils allows unauthorized access.",
    "requiredAction": "Apply updates.",
    "dueDate": "2024-04-01",
    "knownRansomwareCampaignUse": "Unknown",
}


def test_cisa_parser():
    record = CISAConnector().normalize(KEV_RECORD)
    assert record.cve_id == "CVE-2024-3094"
    assert record.products[0]["product"] == "XZ Utils"
    assert record.published_at.year == 2024


def test_nvd_parser_selects_official_cvss_and_cpe():
    record = NVDConnector().normalize(
        {
            "id": "CVE-2024-3094",
            "vulnStatus": "Analyzed",
            "published": "2024-03-29T10:15:00.000Z",
            "lastModified": "2024-03-30T10:15:00.000Z",
            "descriptions": [{"lang": "en", "value": "Malicious code was discovered."}],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "nvd@nist.gov",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "baseScore": 9.8,
                        },
                    }
                ]
            },
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-506"}]}],
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "criteria": "cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*",
                                    "vulnerable": True,
                                }
                            ]
                        }
                    ]
                }
            ],
        }
    )
    assert record.cvss_score == 9.8
    assert record.cvss_version == "3.1"
    assert record.cwe_ids == ["CWE-506"]
    assert record.products[0]["cpe23"].startswith("cpe:2.3:a:tukaani")


def test_osv_parser_keeps_ranges_without_inventing_score():
    record = OSVConnector().normalize(
        {
            "id": "CVE-2024-3094",
            "summary": "XZ backdoor",
            "details": "Upstream malicious code.",
            "published": "2024-03-29T10:15:00Z",
            "modified": "2024-03-30T10:15:00Z",
            "affected": [
                {
                    "package": {"ecosystem": "Debian", "name": "xz-utils"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "5.6.0"}, {"fixed": "5.6.1"}],
                        }
                    ],
                }
            ],
        },
        "CVE-2024-3094",
    )
    assert record.cvss_score is None
    assert record.products[0]["conditions"]["ranges"][0]["events"][1] == {"fixed": "5.6.1"}


async def test_ingestion_deduplicates_cve_and_snapshots_changes(client, app, admin_auth):
    async with app.state.sessionmaker() as db:
        source = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="CISA KEV", type="CISA_KEV"),
            app.state.test_admin["id"],
        )
        record = CISAConnector().normalize(KEV_RECORD)
        assert await ingest_record(db, source, record) == (True, False)
        await db.commit()
        assert await ingest_record(db, source, record) == (False, False)
        changed = deepcopy(record)
        changed.raw = {**changed.raw, "shortDescription": "Updated official description"}
        changed.summary = "Updated official description"
        assert await ingest_record(db, source, changed) == (False, True)
        await db.commit()
        assert await db.scalar(select(func.count()).select_from(SourceItem)) == 1
        assert await db.scalar(select(func.count()).select_from(Vulnerability)) == 1
        assert await db.scalar(select(func.count()).select_from(VulnerabilitySnapshot)) == 2
    response = await client.get("/api/v1/vulnerabilities?q=CVE-2024-3094")
    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["items"][0]["cve_id"] == "CVE-2024-3094"
    response = await client.get("/api/v1/vulnerabilities?q=CVE-1999-0000")
    assert response.status_code == 200
    assert response.json()["total"] == 0
    assert response.json()["items"] == []


async def test_source_api_and_secret_redaction(client, app, admin_auth):
    response = await client.post(
        "/api/v1/sources",
        json={"name": "NVD", "type": "NVD_CVE", "config": {"api_key": "test-private-api-key"}},
        headers=admin_auth,
    )
    assert response.status_code == 201
    body = response.json()
    assert "test-private-api-key" not in str(body)
    assert body["health"]["status"] == "NEVER_RUN"
    response = await client.get("/api/v1/sources", headers=admin_auth)
    assert response.status_code == 200
    assert "api_key" not in str(response.json())
    async with app.state.sessionmaker() as db:
        stored = await db.scalar(select(Source).where(Source.type == "NVD_CVE"))
        assert "test-private-api-key" not in stored.config_ciphertext


async def test_ingestion_distinguishes_cpe_variants(app):
    async with app.state.sessionmaker() as db:
        source = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="NVD", type="NVD_CVE"),
            app.state.test_admin["id"],
        )
        record = NVDConnector().normalize(
            {
                "id": "CVE-2024-3094",
                "descriptions": [{"lang": "en", "value": "XZ backdoor"}],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "criteria": "cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*",
                                        "vulnerable": True,
                                    },
                                    {
                                        "criteria": "cpe:2.3:a:tukaani:xz:5.6.1:*:*:*:*:*:*:*",
                                        "vulnerable": True,
                                    },
                                ]
                            }
                        ]
                    }
                ],
            }
        )
        await ingest_record(db, source, record)
        await ingest_record(db, source, record)
        await db.commit()
        products = await db.scalars(select(AffectedProduct).order_by(AffectedProduct.cpe23))
        assert [product.cpe23 for product in products] == [
            "cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:tukaani:xz:5.6.1:*:*:*:*:*:*:*",
        ]


async def test_dispatch_retries_stale_running_source_only(app, monkeypatch):
    async with app.state.sessionmaker() as db:
        stale = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="CISA KEV", type="CISA_KEV"),
            app.state.test_admin["id"],
        )
        active = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="NVD", type="NVD_CVE"),
            app.state.test_admin["id"],
        )
        stale.health.status = "RUNNING"
        stale.health.last_started_at = utcnow() - timedelta(minutes=11)
        stale.health.next_run_at = utcnow()
        active.health.status = "RUNNING"
        active.health.last_started_at = utcnow()
        active.health.next_run_at = utcnow()
        await db.commit()
        dispatched = []

        async def fake_sync(db, settings, source_id, *, scheduled):
            from types import SimpleNamespace

            assert scheduled
            dispatched.append(source_id)
            return SimpleNamespace(status="SUCCEEDED")

        monkeypatch.setattr("app.services.intelligence.sync_source", fake_sync)
        assert await dispatch_due_sources(db, app.state.settings) == 1
        assert dispatched == [stale.id]


async def test_parallel_routes(app, monkeypatch):
    import asyncio

    from app.connectors.builtin import CONNECTORS, ConnectorError, FetchResult
    from app.models.intelligence import SourceHealth

    settings = app.state.settings.model_copy(update={"tor_proxy": "socks5h://127.0.0.1:9050"})
    barrier = asyncio.Barrier(2)
    routes = []

    async def download(client, config, checkpoint):
        routes.append(config.get("use_tor", False))
        await asyncio.wait_for(barrier.wait(), 3)
        if config.get("use_tor"):
            raise ConnectorError("offline")
        return FetchResult([], 200)

    async with app.state.sessionmaker() as db:
        for kind, tor in [("NVD_CVE", True), ("CISA_KEV", False)]:
            monkeypatch.setattr(CONNECTORS[kind], "fetch", download)
            src = await create_source(
                db,
                settings,
                SourceCreate(name=kind, type=kind, config={"use_tor": tor}),
                app.state.test_admin["id"],
            )
            src.health.next_run_at = utcnow()
        await db.commit()
        assert await dispatch_due_sources(db, settings) == 2
        assert sorted(routes) == [False, True]
        assert sorted(await db.scalars(select(SourceHealth.status))) == ["ERROR", "HEALTHY"]
