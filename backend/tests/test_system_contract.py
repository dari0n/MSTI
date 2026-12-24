from uuid import uuid4

import pytest


@pytest.mark.parametrize(
    ("path", "expected"),
    [("live", {"status": "ok"}), ("ready", {"status": "ready", "database": "ok"})],
)
async def test_health_contract(client, path, expected):
    response = await client.get(f"/api/v1/health/{path}")
    assert response.status_code == 200
    assert response.json() == expected


async def test_unknown_operation(client, admin_auth):
    response = await client.get(f"/api/v1/operations/{uuid4()}", headers=admin_auth)
    assert response.status_code == 404


async def test_dashboard_empty_counts(client, admin_auth):
    response = await client.get("/api/v1/dashboard/summary", headers=admin_auth)
    assert response.status_code == 200
    for key in (
        "total_chats",
        "enabled_chats",
        "publications_sent",
        "publications_failed",
        "publications_pending",
        "moderation_pending",
    ):
        assert response.json()[key] == 0


@pytest.mark.parametrize(
    "path",
    ["dashboard/summary", "sources", "vulnerabilities", "telegram/publications"],
)
async def test_reject_anonymous_read(client, path):
    assert (await client.get(f"/api/v1/{path}")).status_code == 401
