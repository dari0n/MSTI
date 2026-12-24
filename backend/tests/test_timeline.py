from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.api.deps import get_current_auth
from app.connectors.builtin import CISAConnector, NormalizedRecord
from app.models.intelligence import Source, Vulnerability
from app.services.intelligence import ingest_record
from app.services.timeline import capture, diff, facts

ROOT = "/api/v1/vulnerabilities/"
CVE = "CVE-2024-3094"


def record(score, fixed=None):
    return NormalizedRecord(
        external_id=CVE,
        cve_id=CVE,
        title="Example",
        summary="Example",
        url=None,
        published_at=None,
        modified_at=None,
        cvss_score=score,
        cvss_version="3.1",
        raw={"score": score, "fixed": fixed, "secret": "not-for-response"},
        products=[
            {
                "vendor": "Test",
                "product": "Mail",
                "version_ranges": [{"introduced": "1", "fixed": fixed}],
                "patch_status": "PATCH_AVAILABLE" if fixed else "UNKNOWN",
            }
        ],
    )


async def test_same_source_reversion_paging_and_favorite(client, admin_auth, app):
    async with app.state.sessionmaker() as db:
        nvd = Source(type="NVD_CVE", name="NVD", base_url="https://example.org")
        kev = Source(type="CISA_KEV", name="KEV", base_url="https://example.org")
        db.add_all([nvd, kev])
        await db.flush()
        await ingest_record(db, nvd, record(0.0))
        await db.commit()
        v = await db.scalar(select(Vulnerability))
        url = ROOT + str(v.id)
        saved = await client.put(url + f"/favorite?version={v.version}", headers=admin_auth)
        assert saved.status_code == 200
        await ingest_record(db, kev, CISAConnector().normalize({"cveID": CVE}))
        await ingest_record(db, nvd, record(8.2, "2.1"))
        await ingest_record(db, nvd, record(0.0))
        await ingest_record(db, nvd, record(0.0))
        await db.commit()
    result = await client.get(url + "/timeline?limit=2")
    assert result.status_code == 200 and "not-for-response" not in result.text
    page = result.json()
    assert page["more"] and len(page["items"]) == 2
    revert, update = page["items"]
    assert revert["unseen"] and update["unseen"]
    fields = {c["field"]: c for c in update["changes"]}
    assert fields["score"]["removed"] == ["0.0"]
    assert fields["score"]["added"] == ["8.2"]
    assert fields["versions"]["removed"] and fields["patches"]["added"]
    assert next(c for c in revert["changes"] if c["field"] == "score")["added"] == ["0.0"]
    older = (await client.get(url + "/timeline?offset=2&limit=2")).json()
    assert not older["more"]
    second, first = older["items"]
    assert second["first"] and second["source"] == "CISA_KEV"
    assert first["first"] and not first["unseen"]
    assert not any(c["removed"] for c in second["changes"])
    await client.put(url + f"/favorite?version={page['version']}", headers=admin_auth)
    assert not any(i["unseen"] for i in (await client.get(url + "/timeline")).json()["items"])


def test_archive_and_missing_values():
    s = SimpleNamespace(
        snapshot_json={"source_type": "CISA_KEV", "raw": {"cveID": CVE, "product": "Mail"}}
    )
    old, partial = facts(s)
    assert not partial and old["products"] == ["Mail"]
    s.snapshot_json["raw"] = {}
    old, partial = facts(s)
    assert partial
    assert not any(c["field"] == "score" for c in diff(old, capture(record(7.4))))


def test_diff_bounds_and_order():
    assert diff({"products": ["x", "y"]}, {"products": ["y", "x"]}) == []
    change = diff(None, {"summary": "x" * 5000})[0]
    assert change["truncated"] and len(change["added"][0]) == 4000
    assert len(diff(None, {"products": [str(x) for x in range(70)]})[0]["added"]) == 50


async def test_denied(client, app):
    url = ROOT + str(uuid4()) + "/timeline"
    assert (await client.get(url)).status_code == 401
    app.dependency_overrides[get_current_auth] = lambda: SimpleNamespace(permissions=set())
    try:
        assert (await client.get(url)).status_code == 403
    finally:
        del app.dependency_overrides[get_current_auth]


@pytest.mark.parametrize("suffix,status", [("", 404), ("?limit=31", 422), ("?offset=-1", 422)])
async def test_invalid_request(client, admin_auth, suffix, status):
    assert (
        await client.get(ROOT + str(uuid4()) + "/timeline" + suffix, headers=admin_auth)
    ).status_code == status
