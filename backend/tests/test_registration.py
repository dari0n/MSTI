import pyotp
from sqlalchemy import select

from app.core.permissions import READ_ONLY_PERMISSIONS
from app.models.system import AuditLog

TEST_PASSWORD = "new-user-strong-password-123"


async def test_registration_is_disabled_by_default(client):
    response = await client.get("/api/v1/auth/registration")
    assert response.status_code == 200
    assert response.json() == {"enabled": False}

    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "reader@example.com", "password": TEST_PASSWORD},
    )
    assert response.status_code == 403
    assert response.json()["code"] == "REGISTRATION_DISABLED"


async def test_registration_requires_mfa_and_assigns_read_only_role(client, app):
    app.state.settings.registration_enabled = True
    response = await client.get("/api/v1/auth/registration")
    assert response.json() == {"enabled": True}

    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "New.Reader@Example.com", "password": "short"},
    )
    assert response.status_code == 422

    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "New.Reader@Example.com", "password": TEST_PASSWORD},
    )
    assert response.status_code == 200
    assert response.json()["mfa_required"] is True
    assert response.json()["mfa_setup_required"] is True
    assert response.json()["user"] is None
    csrf = response.json()["csrf_token"]
    assert (await client.get("/api/v1/auth/me")).status_code == 401

    response = await client.post("/api/v1/auth/mfa/enroll", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    secret = response.json()["secret"]
    response = await client.post(
        "/api/v1/auth/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now()},
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 200
    assert response.json()["user"]["email"] == "new.reader@example.com"
    assert response.json()["user"]["roles"] == ["READ_ONLY"]
    assert response.json()["user"]["mfa_enabled"] is True
    assert set(response.json()["user"]["permissions"]) == set(READ_ONLY_PERMISSIONS)
    csrf = response.json()["csrf_token"]

    assert (await client.get("/api/v1/dashboard/summary")).status_code == 200
    assert (await client.get("/api/v1/telegram/chats")).status_code == 200
    assert (await client.get("/api/v1/audit")).status_code == 403
    assert (await client.get("/api/v1/settings")).status_code == 403

    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "NEW.READER@example.com", "password": TEST_PASSWORD},
    )
    assert response.status_code == 409
    assert response.json()["code"] == "USER_ALREADY_EXISTS"

    await client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "new.reader@example.com", "password": TEST_PASSWORD},
    )
    assert response.status_code == 200
    assert response.json()["mfa_required"] is True
    assert response.json()["mfa_setup_required"] is False

    async with app.state.sessionmaker() as db:
        entry = await db.scalar(select(AuditLog).where(AuditLog.action == "auth.user.register"))
        assert entry is not None
        assert entry.actor_type == "ANONYMOUS"
        assert entry.after_json["email"] == "new.reader@example.com"
        assert TEST_PASSWORD not in str(entry.before_json) + str(entry.after_json)
