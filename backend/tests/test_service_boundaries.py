from dataclasses import replace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from app.connectors.builtin import FetchResult, NormalizedRecord
from app.core.config import DEV_SECRET_KEY, Settings
from app.main import create_app
from app.schemas.telegram import ChatSettingsIn
from app.schemas.users import UserRoleUpdate
from app.services.intelligence import CONNECTORS


def test_settings_validation():
    for value in (DEV_SECRET_KEY, "too short"):
        with pytest.raises(ValueError, match="MAILSEC_SECRET_KEY"):
            Settings(_env_file=None, environment="production", secret_key=value)
    assert (
        Settings(_env_file=None, environment="production", secret_key="a" * 32).environment
        == "production"
    )
    for payload in ({"severity": []}, {"asset_relevance": ["bad"]}, {"publication_mode": "bad"}):
        with pytest.raises(ValueError):
            ChatSettingsIn(**payload)
    with pytest.raises(ValueError):
        UserRoleUpdate(role="ADMIN", reason="   ")


async def test_lifespan_cors_and_errors(app):
    from fastapi import HTTPException

    origin = "https://example.invalid"
    local = create_app(app.state.settings.model_copy(update={"cors_origins": origin}))

    @local.get("/fixture")
    async def fixture(fail: bool):
        if fail:
            raise RuntimeError("private diagnostic")
        raise HTTPException(401)

    async with (
        local.router.lifespan_context(local),
        AsyncClient(
            transport=ASGITransport(app=local, raise_app_exceptions=False),
            base_url="http://testserver",
        ) as client,
    ):
        response = await client.get("/", headers={"Origin": origin})
        assert response.headers["access-control-allow-origin"] == origin
        assert response.json()["status"] == "running"
        assert (await client.get("/metrics")).status_code == 200
        assert (await client.get("/fixture?fail=false")).json()["code"] == "UNAUTHORIZED"
        assert (await client.get("/missing")).json()["code"] == "HTTP_ERROR"
        error = await client.get("/fixture?fail=true")
        assert error.status_code == 500 and "private diagnostic" not in error.text


async def test_source_sync_promotes_advisory_and_preserves_history(client, admin_auth, monkeypatch):
    url = "/api/v1/sources"

    async def create(kind):
        return await client.post(url, json={"type": kind, "name": "Fixture"}, headers=admin_auth)

    assert (await create("UNKNOWN")).status_code == 422
    source = (await create("CISA_KEV")).json()
    assert (await create("CISA_KEV")).status_code == 409
    path = url + "/" + source["id"]
    assert (await client.get(path)).headers["etag"] == '"1"'
    update = await client.patch(path, json={"name": "Updated", "config": {}}, headers=admin_auth)
    assert update.json()["name"] == "Updated"
    from app.models.base import utcnow

    first = NormalizedRecord("notice-1", None, "Notice", "test", None, None, None, {"n": 1})
    first.cvss_score = 8.1
    second = replace(
        first,
        raw={"n": 2},
        cve_id="CVE-2099-1112",
        modified_at=utcnow(),
        products=[
            {
                "vendor": "Example",
                "product": "Example",
                "version_ranges": [{}],
                "conditions": {"first_patched_version": "2.0", "vulnerable_version_range": "<2.0"},
            }
        ],
    )
    fetch = AsyncMock(
        side_effect=[
            FetchResult([first], 200, {"etag": "v1"}),
            FetchResult([second], 200, checkpoint={"next_cursor": "v2"}),
            FetchResult([], 200),
        ]
    )
    monkeypatch.setattr(CONNECTORS["CISA_KEV"], "fetch", fetch)
    for expected in [(1, 0), (0, 1), (0, 0)]:
        result = (await client.post(path + "/sync", headers=admin_auth)).json()
        assert result["status"] == "SUCCEEDED", result
        assert (result["items_created"], result["items_updated"]) == expected
    assert fetch.await_args_list[1].args[2] == {"etag": "v1"}
    assert fetch.await_args_list[2].args[2] == {"next_cursor": "v2"}
    feed = (await client.get("/api/v1/vulnerabilities")).json()
    assert feed["total"] == 1 and feed["items"][0]["cve_id"] == second.cve_id
    events = (
        await client.get("/api/v1/vulnerabilities/" + feed["items"][0]["id"] + "/lifecycle")
    ).json()
    labels = [event["label"] for event in events]
    assert "Последнее обновление источника" in labels
    assert sum("CVSS" in label for label in labels) == 1
    assert sum("исправлении" in label for label in labels) == 1
    empty = url + "/" + (await create("NVD_CVE")).json()["id"]
    for target in (path, empty):
        assert (
            await client.request(
                "DELETE", target, json={"reason": "fixture cleanup"}, headers=admin_auth
            )
        ).status_code == 204
    assert not (await client.get(path)).json()["enabled"]
    assert (await client.get(empty)).status_code == 404


async def test_missing_vulnerability(client, admin_auth):
    path = "/api/v1/vulnerabilities/" + str(uuid4())
    for suffix in ("", "/lifecycle", "/telegram"):
        assert (await client.get(path + suffix)).status_code == 404
    assert (
        await client.post(
            path + "/telegram", params={"chat_id": str(uuid4()), "version": 1}, headers=admin_auth
        )
    ).status_code == 404


def test_tag_limits_and_category_boundaries():
    from app.services.categories import classify_categories
    from app.services.tag_rules_v1 import clean

    assert clean("OWA\x00") == ""
    assert clean("ß" * 81) == clean("x" * 121) == ""
    assert classify_categories("XSS", "", []) == ["XSS"]
    assert classify_categories("prefixXSS", "", []) == []


def test_legacy_feed_snapshots():
    from types import SimpleNamespace

    from app.services.timeline import facts

    for kind in ("RSS_ATOM", "OSV"):
        data, missing = facts(
            SimpleNamespace(
                snapshot_json={
                    "title": "old",
                    "source_type": kind,
                    "external_id": "CVE-2099-1112",
                    "raw": {"id": "fixture"},
                }
            )
        )
        assert not missing and data["title"] == "old"


async def test_validation_and_missing_entities(client, admin_auth):
    response = await client.patch(
        "/api/v1/settings",
        json={"reason": "invalid setting", "values": {"telegram.auto_first": "false"}},
        headers=admin_auth,
    )
    assert response.status_code == 422
    response = await client.post(
        f"/api/v1/vulnerabilities/{uuid4()}/tags", json={"label": "OWA"}, headers=admin_auth
    )
    assert response.status_code == 404
    response = await client.post(
        "/api/v1/stix/reports/missing/review",
        params={"modified": "2021-01-01T00:00:00Z"},
        headers=admin_auth,
    )
    assert response.status_code == 404


@pytest.mark.parametrize("kind", ["favorite", "tag"])
async def test_conflicting_preference_write_rolls_back(app, monkeypatch, kind):
    from sqlalchemy import select
    from sqlalchemy.exc import IntegrityError

    from app.core.errors import AppError
    from app.models.intelligence import Favorite, Vulnerability
    from app.services.favorites import set_favorite
    from app.services.tags import edit_tag

    async with app.state.sessionmaker() as db:
        row = Vulnerability(
            record_type="ADVISORY",
            normalization_key="example",
            title="demo",
            canonical_summary="demo",
        )
        db.add(row)
        await db.commit()
        user = app.state.test_admin["id"]
        vid = row.id
        monkeypatch.setattr(
            db,
            "commit",
            AsyncMock(side_effect=IntegrityError("concurrent insert", {}, ValueError())),
        )
        with pytest.raises(AppError) as error:
            if kind == "favorite":
                await set_favorite(db, user, vid, row.version)
            else:
                await edit_tag(db, user, vid, "demo", False)
        assert error.value.status_code == 409
        assert not db.in_transaction()
        assert not await db.scalar(select(Favorite))
        from app.services.tags import tags_for

        assert not (await tags_for(db, [vid])).get(vid)
