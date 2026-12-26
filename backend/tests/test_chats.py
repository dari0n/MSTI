from sqlalchemy import func, select

from app.models.telegram import Publication


async def _create_chat(client, headers, chat_id=-1001234567890):
    response = await client.post(
        "/api/v1/telegram/chats",
        json={"telegram_chat_id": chat_id, "title": "Security Operations"},
        headers=headers,
    )
    assert response.status_code == 201
    return response.json()


async def test_chat_is_disabled_by_default_and_versioned(client, admin_auth):
    chat = await _create_chat(client, admin_auth)
    assert chat["enabled"] is False
    assert chat["resource_version"] == 1
    assert chat["settings"]["publication_mode"] == "APPROVAL_REQUIRED"

    response = await client.post(
        "/api/v1/telegram/chats",
        json={"telegram_chat_id": chat["telegram_chat_id"], "title": "Duplicate"},
        headers=admin_auth,
    )
    assert response.status_code == 409

    response = await client.patch(
        f"/api/v1/telegram/chats/{chat['id']}",
        json={"title": "Updated"},
        headers={**admin_auth, "If-Match": '"1"'},
    )
    assert response.status_code == 200
    assert response.json()["resource_version"] == 2
    response = await client.patch(
        f"/api/v1/telegram/chats/{chat['id']}",
        json={"title": "Stale overwrite"},
        headers={**admin_auth, "If-Match": '"1"'},
    )
    assert response.status_code == 409
    assert response.json()["code"] == "VERSION_CONFLICT"


async def test_csrf_is_required_for_chat_mutation(client, admin_auth):
    response = await client.post(
        "/api/v1/telegram/chats",
        json={"telegram_chat_id": -1001, "title": "No CSRF"},
    )
    assert response.status_code == 403
    response = await client.post(
        "/api/v1/telegram/chats",
        json={"telegram_chat_id": -1001, "title": "No CSRF"},
        headers={"X-CSRF-Token": "invalid"},
    )
    assert response.status_code == 403


async def test_test_publication_is_idempotent(client, app, admin_auth, monkeypatch):
    queued = []
    monkeypatch.setattr(
        "app.api.routes.chats.deliver_publication_task.delay",
        lambda publication_id: queued.append(publication_id),
    )
    chat = await _create_chat(client, admin_auth)
    response = await client.post(
        f"/api/v1/telegram/chats/{chat['id']}/test",
        headers={**admin_auth, "Idempotency-Key": "test-key-0001"},
    )
    assert response.status_code == 403
    response = await client.post(
        f"/api/v1/telegram/chats/{chat['id']}/enable",
        json={"reason": "Verified chat ownership"},
        headers=admin_auth,
    )
    assert response.status_code == 200
    first = await client.post(
        f"/api/v1/telegram/chats/{chat['id']}/test",
        headers={**admin_auth, "Idempotency-Key": "test-key-0001"},
    )
    second = await client.post(
        f"/api/v1/telegram/chats/{chat['id']}/test",
        headers={**admin_auth, "Idempotency-Key": "test-key-0001"},
    )
    assert first.status_code == second.status_code == 202
    assert first.json()["operation_id"] == second.json()["operation_id"]
    async with app.state.sessionmaker() as db:
        count = await db.scalar(select(func.count(Publication.id)))
        assert count == 1
    assert len(queued) == 2  # HTTP action is repeatable; database delivery key is unique.


async def test_global_kill_switch_blocks_enqueue(client, admin_auth):
    chat = await _create_chat(client, admin_auth)
    await client.post(
        f"/api/v1/telegram/chats/{chat['id']}/enable",
        json={"reason": "Verified chat ownership"},
        headers=admin_auth,
    )
    response = await client.patch(
        "/api/v1/settings",
        json={
            "values": {"telegram.publishing_enabled": False},
            "reason": "Emergency publication stop",
        },
        headers=admin_auth,
    )
    assert response.status_code == 200
    response = await client.post(
        f"/api/v1/telegram/chats/{chat['id']}/test",
        headers={**admin_auth, "Idempotency-Key": "blocked-test-key"},
    )
    assert response.status_code == 503
    assert response.json()["code"] == "PUBLISHING_DISABLED"


async def test_chat_vendor_product_filter_round_trip_and_validation(client, admin_auth):
    chat = await _create_chat(client, admin_auth)
    assert chat["settings"]["vendor_products"] == []
    settings = {
        **chat["settings"],
        "categories": ["RCE", "RCE"],
        "vendor_products": [
            {"vendor": "Postfix", "product": "Postfix"},
            {"vendor": "postfix", "product": "postfix"},
        ],
    }

    response = await client.patch(
        f"/api/v1/telegram/chats/{chat['id']}",
        json={"settings": settings},
        headers={**admin_auth, "If-Match": '"1"'},
    )
    assert response.status_code == 200
    assert response.json()["settings"]["categories"] == ["RCE"]
    assert response.json()["settings"]["vendor_products"] == [
        {"vendor": "postfix", "product": "postfix"}
    ]

    settings["vendor_products"] = [{"vendor": " ", "product": " "}]
    response = await client.patch(
        f"/api/v1/telegram/chats/{chat['id']}",
        json={"settings": settings},
        headers={**admin_auth, "If-Match": '"2"'},
    )
    assert response.status_code == 422

    settings["vendor_products"] = [{"vendor": "Microsoft", "product": ""}]
    response = await client.patch(
        f"/api/v1/telegram/chats/{chat['id']}",
        json={"settings": settings},
        headers={**admin_auth, "If-Match": '"2"'},
    )
    assert response.status_code == 200
    assert response.json()["settings"]["vendor_products"] == [
        {"vendor": "Microsoft", "product": ""}
    ]

    settings["categories"] = ["NOT_A_CATEGORY"]
    response = await client.patch(
        f"/api/v1/telegram/chats/{chat['id']}",
        json={"settings": settings},
        headers={**admin_auth, "If-Match": '"3"'},
    )
    assert response.status_code == 422


async def test_post_template_round_trip(client, admin_auth):
    chat = await _create_chat(client, admin_auth)
    path = f"/api/v1/telegram/chats/{chat['id']}"
    headers = {**admin_auth, "If-Match": '"1"'}
    assert (
        await client.patch(path, headers=headers, json={"settings": {"post_template": "bad"}})
    ).status_code == 422
    template = "{heading}\n\n{summary}\n#SOC"
    response = await client.patch(
        path, headers=headers, json={"settings": {"post_template": template}}
    )
    assert response.status_code == 200, response.text
    assert (await client.get(path)).json()["settings"]["post_template"] == template
    response = await client.patch(
        path,
        headers={**admin_auth, "If-Match": '"2"'},
        json={"settings": {"publication_mode": "AUTOMATIC"}},
    )
    assert response.json()["settings"]["post_template"] == template


async def test_chat_pages_and_filters(client, admin_auth):
    base = "/api/v1/telegram/chats"
    ids = {(await _create_chat(client, admin_auth, i))["id"] for i in (-101, -102)}
    page = (
        await client.get(
            base,
            params={"q": "Operations", "status": "DISABLED", "include_total": True, "limit": 1},
        )
    ).json()
    assert page["total"] == 2 and page["next_cursor"]
    second = (await client.get(base, params={"cursor": page["next_cursor"]})).json()
    assert {page["items"][0]["id"], second["items"][0]["id"]} == ids
    assert not (await client.get(base + "?status=ENABLED")).json()["items"]
    for param in ("cursor=invalid", "status=invalid"):
        assert (await client.get(base + "?" + param)).status_code == 400


async def test_chat_lifecycle_audit_and_fallback(client, admin_auth, monkeypatch):
    from datetime import timedelta
    from uuid import uuid4

    from app.models.base import utcnow

    chat = await _create_chat(client, admin_auth)
    url = "/api/v1/telegram/chats/" + chat["id"]
    reason = {"reason": "lifecycle test"}
    for tag, code in [("bad", 400), ("1", 200)]:
        res = await client.patch(
            url, json={"description": "local test"}, headers={**admin_auth, "If-Match": tag}
        )
        assert res.status_code == code
    for action in ("enable", "disable", "enable"):
        assert (
            await client.post(url + "/" + action, headers=admin_auth, json=reason)
        ).status_code == 200
    assert (await client.post(url + "/test", headers=admin_auth)).status_code == 400

    def unavailable(*args):
        raise RuntimeError("offline")

    monkeypatch.setattr("app.api.routes.chats.deliver_publication_task.delay", unavailable)
    headers = {**admin_auth, "Idempotency-Key": "test-dispatch-01"}
    assert (await client.post(url + "/test", headers=headers)).status_code == 202
    for path in (url + "/publications", "/api/v1/telegram/publications"):
        assert (await client.get(path)).json()[0]["status"] == "PENDING"
    for until, code in [
        (utcnow().replace(tzinfo=None), 422),
        (utcnow(), 422),
        (utcnow() + timedelta(hours=1), 200),
    ]:
        response = await client.post(
            url + "/block", headers=admin_auth, json={**reason, "blocked_until": until.isoformat()}
        )
        assert response.status_code == code
    assert (
        await client.post(url + "/test", headers={**headers, "Idempotency-Key": "test-dispatch-02"})
    ).status_code == 403
    assert (await client.request("DELETE", url, json=reason, headers=admin_auth)).status_code == 204
    assert (await client.get(url)).status_code == 404
    audit = "/api/v1/audit"
    row = (await client.get(audit)).json()[0]
    assert (await client.get(audit + "/" + row["id"])).json() == row
    assert (await client.get(audit + "/" + str(uuid4()))).status_code == 404
    assert (
        await client.post(f"/api/v1/telegram/publications/{uuid4()}/cancel", headers=admin_auth)
    ).status_code == 404
