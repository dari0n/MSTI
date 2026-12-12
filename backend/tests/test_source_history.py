from datetime import timedelta
from uuid import uuid4

from app.models.base import utcnow
from app.models.intelligence import Source, SourceFetchHistory, SourceItem


async def seed_history_and_items(app):
    async with app.state.sessionmaker() as db:
        now = utcnow()
        source = Source(
            name="Test source",
            type="NVD_CVE",
            base_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            config_ciphertext="",
        )
        other = Source(
            name="Other source",
            type="CISA_KEV",
            base_url="https://www.cisa.gov/known_exploited_vulnerabilities.json",
            config_ciphertext="",
        )
        db.add_all([source, other])
        await db.flush()
        for index, status in enumerate(["SUCCEEDED", "FAILED", "SUCCEEDED"]):
            db.add(
                SourceFetchHistory(
                    source_id=source.id,
                    status=status,
                    http_status=200 if status == "SUCCEEDED" else 503,
                    items_received=3 - index,
                    items_created=1,
                    items_updated=0,
                    duration_ms=100 + index,
                    error="Upstream unavailable" if status == "FAILED" else None,
                    started_at=now - timedelta(hours=index + 1),
                    finished_at=now - timedelta(hours=index + 1) + timedelta(seconds=1),
                )
            )
        for index, (external_id, text) in enumerate(
            [
                ("CVE-2024-0001", "OpenSSL memory corruption"),
                ("CVE-2024-0002", "Postfix denial of service"),
                ("GHSA-TEST-0003", "Unrelated advisory"),
            ]
        ):
            db.add(
                SourceItem(
                    source_id=source.id,
                    external_id=external_id,
                    canonical_url=f"https://example.com/advisories/{external_id.lower()}",
                    content_hash=f"{index:064d}",
                    content_text=text,
                    raw_payload={"id": external_id, "description": text},
                    fetched_at=now - timedelta(hours=index + 1),
                )
            )
        db.add(
            SourceItem(
                source_id=other.id,
                external_id="CVE-OTHER",
                canonical_url="https://example.com/other",
                content_hash="f" * 64,
                content_text="Other source item",
                raw_payload={"id": "CVE-OTHER"},
            )
        )
        await db.commit()
        return source.id, other.id


async def test_source_history_filter_sort_and_pagination(client, app, admin_auth):
    source_id, _ = await seed_history_and_items(app)

    response = await client.get(
        f"/api/v1/sources/{source_id}/history?limit=2", headers=admin_auth
    )
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 3
    assert body["limit"] == 2
    assert body["offset"] == 0
    assert [item["status"] for item in body["items"]] == ["SUCCEEDED", "FAILED"]
    assert body["items"][1]["http_status"] == 503
    assert body["items"][1]["error"] == "Upstream unavailable"
    assert "config" not in str(body)

    response = await client.get(
        f"/api/v1/sources/{source_id}/history?status=FAILED", headers=admin_auth
    )
    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert len(response.json()["items"]) == 1

    response = await client.get(
        f"/api/v1/sources/{source_id}/history?limit=1&offset=2", headers=admin_auth
    )
    assert response.status_code == 200
    assert response.json()["total"] == 3
    assert len(response.json()["items"]) == 1


async def test_source_items_search_detail_and_empty_result(client, app, admin_auth):
    source_id, _ = await seed_history_and_items(app)

    response = await client.get(
        f"/api/v1/sources/{source_id}/items?limit=2", headers=admin_auth
    )
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 3
    assert [item["external_id"] for item in body["items"]] == [
        "CVE-2024-0001",
        "CVE-2024-0002",
    ]
    assert "raw_payload" not in body["items"][0]
    assert "content_text" not in body["items"][0]

    response = await client.get(
        f"/api/v1/sources/{source_id}/items?q=postfix", headers=admin_auth
    )
    assert response.status_code == 200
    assert response.json()["total"] == 1
    item_id = response.json()["items"][0]["id"]

    response = await client.get(
        f"/api/v1/sources/{source_id}/items/{item_id}", headers=admin_auth
    )
    assert response.status_code == 200
    detail = response.json()
    assert detail["content_text"] == "Postfix denial of service"
    assert detail["raw_payload"]["id"] == "CVE-2024-0002"

    response = await client.get(
        f"/api/v1/sources/{source_id}/items?q=not-present", headers=admin_auth
    )
    assert response.status_code == 200
    assert response.json() == {"items": [], "total": 0, "limit": 50, "offset": 0}


async def test_source_history_and_items_enforce_source_scope_and_auth(client, app, admin_auth):
    source_id, other_id = await seed_history_and_items(app)

    response = await client.get(
        f"/api/v1/sources/{other_id}/items", headers=admin_auth
    )
    other_item_id = response.json()["items"][0]["id"]
    response = await client.get(
        f"/api/v1/sources/{source_id}/items/{other_item_id}", headers=admin_auth
    )
    assert response.status_code == 404

    for path in ("history", "items"):
        response = await client.get(
            f"/api/v1/sources/{uuid4()}/{path}", headers=admin_auth
        )
        assert response.status_code == 404

    client.cookies.clear()
    response = await client.get(f"/api/v1/sources/{source_id}/history")
    assert response.status_code == 401
