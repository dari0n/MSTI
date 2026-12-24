from datetime import timedelta

import pytest

from app.models.base import utcnow
from app.models.intelligence import Source, SourceFetchHistory, SourceHealth, Vulnerability

URL = "/api/v1/analytics/collection"


async def test_requires_session(client):
    assert (await client.get(URL)).status_code == 401


@pytest.mark.parametrize("hours", ["0", "-1", "721", "abc"])
async def test_window_limits(client, admin_auth, hours):
    response = await client.get(URL, params={"hours": hours}, headers=admin_auth)
    assert response.status_code == 422


async def test_collection_window(client, admin_auth, app):
    now = utcnow()
    old = now - timedelta(days=2)
    async with app.state.sessionmaker() as db:
        src = Source(
            name="KEV",
            type="CISA_KEV",
            base_url="https://example.org",
            health=SourceHealth(status="ERROR", last_success_at=old, last_error="private"),
        )
        db.add(src)
        await db.flush()
        for status, end in [("FAILED", now), ("SUCCEEDED", old), ("RUNNING", None)]:
            db.add(SourceFetchHistory(source_id=src.id, status=status, finished_at=end))
        for key, kind, seen in [("a", "CVE", now), ("b", "ADVISORY", now), ("c", "CVE", old)]:
            db.add(
                Vulnerability(
                    title=key, record_type=kind, normalization_key=key, first_seen_at=seen
                )
            )
        await db.commit()
    response = await client.get(URL, headers=admin_auth)
    assert response.status_code == 200
    assert "private" not in response.text
    data = response.json()
    assert data["new_cves"] == data["new_advisories"] == 1
    source = next(row for row in data["sources"] if row["type"] == "CISA_KEV")
    assert source["freshness"] == "STALE"
    assert (source["failed"], source["succeeded"]) == (1, 0)
    wider = (await client.get(URL, params={"hours": 720}, headers=admin_auth)).json()
    assert wider["new_cves"] == 2
    assert next(s for s in wider["sources"] if s["type"] == "CISA_KEV")["succeeded"] == 1


@pytest.mark.parametrize("granted", [set(), {"source:read"}, {"vulnerability:read"}])
async def test_requires_both_permissions(client, app, granted):
    from types import SimpleNamespace

    from app.api.deps import get_current_auth

    app.dependency_overrides[get_current_auth] = lambda: SimpleNamespace(permissions=granted)
    try:
        assert (await client.get(URL)).status_code == 403
    finally:
        del app.dependency_overrides[get_current_auth]


async def test_empty_report(client, admin_auth):
    data = (await client.get(URL, headers=admin_auth)).json()
    assert data["sources"] == []
    assert data["new_cves"] == data["new_advisories"] == 0
