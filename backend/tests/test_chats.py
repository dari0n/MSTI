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
