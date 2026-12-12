import time
from uuid import uuid4

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.core.errors import AppError
from app.core.security import SecretBox, hash_password
from app.models.auth import AuthSession, MFACredential, Role, User
from app.models.system import AuditLog
from app.services.registration import ensure_read_only_role
from app.services.users import update_user_role

TEST_PASSWORD = "managed-user-strong-password-123"


async def create_managed_user(app, email: str, role_code: str = "READ_ONLY") -> dict:
    secret = pyotp.random_base32()
    async with app.state.sessionmaker() as db:
        if role_code == "READ_ONLY":
            role = await ensure_read_only_role(db)
        else:
            role = await db.scalar(select(Role).where(Role.code == role_code))
            assert role is not None
        user = User(
            email=email,
            password_hash=hash_password(TEST_PASSWORD),
            is_active=True,
            roles=[role],
            mfa=MFACredential(
                enabled=True,
                secret_ciphertext=SecretBox(app.state.settings.secret_key).encrypt(secret),
                recovery_code_hashes=[],
            ),
        )
        db.add(user)
        await db.commit()
        return {"id": user.id, "email": email, "secret": secret}


async def login(
    client: AsyncClient, email: str, secret: str, *, time_offset: int = 0
) -> dict[str, str]:
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": TEST_PASSWORD},
    )
    assert response.status_code == 200
    csrf = response.json()["csrf_token"]
    response = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"code": pyotp.TOTP(secret).at(int(time.time()) + time_offset)},
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 200
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def test_admin_can_list_and_search_users(client, admin_auth):
    response = await client.get("/api/v1/users", headers=admin_auth)
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 1
    assert payload["items"][0]["email"] == "admin@example.com"
    assert payload["items"][0]["roles"] == ["ADMIN"]
    assert {"user:read", "user:write"} <= set(payload["items"][0]["permissions"])
    assert payload["items"][0]["mfa_enabled"] is True

    response = await client.get("/api/v1/users?q=missing&limit=10&offset=0", headers=admin_auth)
    assert response.status_code == 200
    assert response.json()["items"] == []
    assert response.json()["total"] == 0


async def test_read_only_user_cannot_manage_users(app):
    reader = await create_managed_user(app, "reader@example.com")
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as reader_client:
        auth = await login(reader_client, reader["email"], reader["secret"])
        response = await reader_client.get("/api/v1/users", headers=auth)
        assert response.status_code == 403
        response = await reader_client.patch(
            f"/api/v1/users/{reader['id']}/roles",
            json={"role": "ADMIN", "reason": "Attempted self privilege escalation"},
            headers={**auth, "If-Match": '"1"'},
        )
        assert response.status_code == 403


async def test_role_changes_revoke_sessions_and_update_permissions(client, app, admin_auth):
    reader = await create_managed_user(app, "promote@example.com")
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as reader_client:
        await login(reader_client, reader["email"], reader["secret"])
        assert (await reader_client.get("/api/v1/auth/me")).status_code == 200

        response = await client.patch(
            f"/api/v1/users/{reader['id']}/roles",
            json={"role": "ADMIN", "reason": "Grant administration duties"},
            headers={**admin_auth, "If-Match": '"1"'},
        )
        assert response.status_code == 200
        promoted = response.json()
        assert promoted["roles"] == ["ADMIN"]
        assert {"user:read", "user:write", "audit:read", "settings:write"} <= set(
            promoted["permissions"]
        )
        assert promoted["resource_version"] == 2
        assert response.headers["etag"] == '"2"'
        assert (await reader_client.get("/api/v1/auth/me")).status_code == 401

        await login(reader_client, reader["email"], reader["secret"], time_offset=30)
        response = await reader_client.get("/api/v1/auth/me")
        assert response.status_code == 200
        assert response.json()["user"]["roles"] == ["ADMIN"]
        assert {"user:read", "user:write"} <= set(response.json()["user"]["permissions"])

        response = await client.patch(
            f"/api/v1/users/{reader['id']}/roles",
            json={"role": "READ_ONLY", "reason": "Return to read-only access"},
            headers={**admin_auth, "If-Match": '"2"'},
        )
        assert response.status_code == 200
        assert response.json()["roles"] == ["READ_ONLY"]
        assert "user:write" not in response.json()["permissions"]
        assert response.json()["resource_version"] == 3
        assert (await reader_client.get("/api/v1/auth/me")).status_code == 401

    async with app.state.sessionmaker() as db:
        sessions = (
            (await db.execute(select(AuthSession).where(AuthSession.user_id == reader["id"])))
            .scalars()
            .all()
        )
        assert len(sessions) == 2
        assert all(session.revoked_at is not None for session in sessions)
        entries = (
            (
                await db.execute(
                    select(AuditLog)
                    .where(AuditLog.action == "auth.user.role_update")
                    .order_by(AuditLog.created_at)
                )
            )
            .scalars()
            .all()
        )
        assert len(entries) == 2
        assert entries[0].before_json["roles"] == ["READ_ONLY"]
        assert entries[0].after_json["roles"] == ["ADMIN"]
        assert entries[0].reason == "Grant administration duties"
        serialized_audit = "".join(
            str(value)
            for entry in entries
            for value in (entry.before_json, entry.after_json, entry.reason)
        )
        assert TEST_PASSWORD not in serialized_audit
        assert reader["secret"] not in serialized_audit
        assert all(session.token_hash not in serialized_audit for session in sessions)


async def test_role_update_validates_preconditions_and_input(client, app, admin_auth):
    reader = await create_managed_user(app, "validation@example.com")
    url = f"/api/v1/users/{reader['id']}/roles"
    payload = {"role": "ADMIN", "reason": "Validate role change"}

    response = await client.patch(url, json=payload, headers=admin_auth)
    assert response.status_code == 428
    assert response.json()["code"] == "PRECONDITION_REQUIRED"

    response = await client.patch(url, json=payload, headers={**admin_auth, "If-Match": '"999"'})
    assert response.status_code == 409
    assert response.json()["code"] == "VERSION_CONFLICT"

    response = await client.patch(
        url,
        json={"role": "SUPERUSER", "reason": "Invalid role"},
        headers={**admin_auth, "If-Match": '"1"'},
    )
    assert response.status_code == 422

    response = await client.patch(
        url,
        json={"role": "READ_ONLY", "reason": "Already read only"},
        headers={**admin_auth, "If-Match": '"1"'},
    )
    assert response.status_code == 409
    assert response.json()["code"] == "ROLE_UNCHANGED"

    response = await client.patch(
        f"/api/v1/users/{uuid4()}/roles",
        json=payload,
        headers={**admin_auth, "If-Match": '"1"'},
    )
    assert response.status_code == 404

    admin_id = app.state.test_admin["id"]
    response = await client.patch(
        f"/api/v1/users/{admin_id}/roles",
        json={"role": "READ_ONLY", "reason": "Attempted self demotion"},
        headers={**admin_auth, "If-Match": '"1"'},
    )
    assert response.status_code == 409
    assert response.json()["code"] == "SELF_ROLE_CHANGE_NOT_ALLOWED"


async def test_last_active_admin_cannot_be_demoted(app):
    reader = await create_managed_user(app, "actor@example.com")
    async with app.state.sessionmaker() as db:
        with pytest.raises(AppError) as raised:
            await update_user_role(
                db,
                app.state.test_admin["id"],
                role_code="READ_ONLY",
                expected_version=1,
                actor_user_id=reader["id"],
                reason="Verify last administrator protection",
            )
        assert raised.value.code == "LAST_ADMIN_REQUIRED"
        await db.rollback()
