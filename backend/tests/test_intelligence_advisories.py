from copy import deepcopy

from sqlalchemy import select

from app.connectors.builtin import FetchResult, GitHubAdvisoriesConnector, NormalizedRecord
from app.models.intelligence import Source
from app.schemas.intelligence import SourceCreate
from app.services.intelligence import create_source, ingest_record, sync_source


async def test_ingests_ghsa_without_cve_and_exposes_advisory_in_feed(client, app, admin_auth):
    async with app.state.sessionmaker() as db:
        source = await create_source(
            db,
            app.state.settings,
            SourceCreate(
                name="GitHub Advisories",
                type="GITHUB_ADVISORIES",
                config={"token": "test-private-github-token"},
            ),
            app.state.test_admin["id"],
        )
        value = {
            "ghsa_id": "GHSA-abcd-1234-efgh",
            "cve_id": None,
            "summary": "Package advisory without a CVE",
            "description": "A reviewed package vulnerability.",
            "published_at": "2026-01-02T03:04:05Z",
            "updated_at": "2026-01-03T03:04:05Z",
            "vulnerabilities": [],
            "cwes": [],
        }
        await ingest_record(db, source, GitHubAdvisoriesConnector().normalize(value))
        await db.commit()

    response = await client.get("/api/v1/vulnerabilities?q=GHSA-ABCD-1234-EFGH")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    item = body["items"][0]
    assert item["record_type"] == "ADVISORY"
    assert item["cve_id"] is None
    assert item["advisory_id"] == "GHSA-ABCD-1234-EFGH"
    assert item["published_at"].startswith("2026-01-02T03:04:05")
    response = await client.get(f"/api/v1/vulnerabilities/{item['id']}")
    assert response.status_code == 200


async def test_github_cvss_does_not_replace_nvd_score(app):
    async with app.state.sessionmaker() as db:
        nvd = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="NVD", type="NVD_CVE"),
            app.state.test_admin["id"],
        )
        github = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="GitHub", type="GITHUB_ADVISORIES"),
            app.state.test_admin["id"],
        )
        official = NormalizedRecord(
            external_id="CVE-2026-12345",
            cve_id="CVE-2026-12345",
            title="Official CVE",
            summary="Official description",
            url=None,
            published_at=None,
            modified_at=None,
            raw={"version": 1},
            cvss_score=9.8,
            cvss_version="3.1",
            cvss_vector="CVSS:3.1/official",
            cvss_source="nvd@nist.gov",
        )
        advisory = deepcopy(official)
        advisory.external_id = "GHSA-ABCD-1234-EFGH"
        advisory.raw = {"version": 2}
        advisory.cvss_score = 5.0
        advisory.cvss_source = "GitHub Advisory Database"
        await ingest_record(db, nvd, official)
        await ingest_record(db, github, advisory)
        await db.commit()
        stored = await db.scalar(select(Source).where(Source.id == nvd.id))
        assert stored is not None
        from app.models.intelligence import CVERecord

        cve = await db.scalar(select(CVERecord).where(CVERecord.cve_id == "CVE-2026-12345"))
        assert float(cve.cvss_score) == 9.8
        assert cve.cvss_source == "nvd@nist.gov"


async def test_failed_ingestion_rolls_back_new_checkpoint(app, monkeypatch):
    async with app.state.sessionmaker() as db:
        source = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="GitHub", type="GITHUB_ADVISORIES"),
            app.state.test_admin["id"],
        )
        source.health.checkpoint = {"modified_since": "2026-01-01"}
        await db.commit()
        record = NormalizedRecord(
            external_id="GHSA-ABCD-1234-EFGH",
            cve_id=None,
            title="Advisory",
            summary="Summary",
            url=None,
            published_at=None,
            modified_at=None,
            raw={},
        )

        async def fake_fetch(client, config, checkpoint):
            return FetchResult([record], 200, {}, {"modified_since": "2026-12-10"})

        async def fail_ingest(db, source, record):
            raise RuntimeError("simulated storage failure")

        from app.services import intelligence

        monkeypatch.setattr(intelligence.CONNECTORS["GITHUB_ADVISORIES"], "fetch", fake_fetch)
        monkeypatch.setattr("app.services.intelligence.ingest_record", fail_ingest)
        result = await sync_source(db, app.state.settings, source.id)
        assert result.status == "FAILED"
        await db.refresh(source.health)
        assert source.health.checkpoint == {"modified_since": "2026-01-01"}


async def test_github_token_is_write_only_and_config_keys_are_validated(client, admin_auth):
    response = await client.post(
        "/api/v1/sources",
        json={
            "name": "GitHub",
            "type": "GITHUB_ADVISORIES",
            "config": {"token": "test-private-github-token", "max_pages": 2},
        },
        headers=admin_auth,
    )
    assert response.status_code == 201
    assert "test-private-github-token" not in str(response.json())
    assert "token" not in response.json()["config"]
    response = await client.post(
        "/api/v1/sources",
        json={"name": "CVE", "type": "CVE_ORG", "config": {"token": "not-supported"}},
        headers=admin_auth,
    )
    assert response.status_code == 422
