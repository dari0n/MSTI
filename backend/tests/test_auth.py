import pyotp

from app.core.security import hash_password
from app.models.auth import Role, User

TEST_PASSWORD = "test-only-strong-password-123"


async def test_full_mfa_login_logout_flow(client, app):
    admin = app.state.test_admin
    response = await client.post(
        "/api/v1/auth/login", json={"email": admin["email"], "password": "wrong"}
    )
    assert response.status_code == 401
    assert response.json()["code"] == "UNAUTHORIZED"

    response = await client.post(
        "/api/v1/auth/login",
        json={"email": admin["email"], "password": admin["password"]},
    )
    assert response.status_code == 200
    assert response.json()["mfa_required"] is True
    csrf = response.json()["csrf_token"]

    assert (await client.get("/api/v1/dashboard/summary")).status_code == 401
    response = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"code": pyotp.TOTP(admin["secret"]).now()},
    )
    assert response.status_code == 403
    assert response.json()["code"] == "CSRF_FAILED"

    response = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"code": pyotp.TOTP(admin["secret"]).now()},
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 200
    assert response.json()["user"]["roles"] == ["ADMIN"]
    csrf = response.json()["csrf_token"]
    assert (await client.get("/api/v1/dashboard/summary")).status_code == 200
    response = await client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 204
    assert (await client.get("/api/v1/auth/me")).status_code == 401


async def test_recovery_code_is_single_use(client, app):
    admin = app.state.test_admin
    recovery = admin["recovery_codes"][0]
    for attempt in range(2):
        response = await client.post(
            "/api/v1/auth/login",
            json={"email": admin["email"], "password": admin["password"]},
        )
        csrf = response.json()["csrf_token"]
        response = await client.post(
            "/api/v1/auth/mfa/verify",
            json={"code": recovery},
            headers={"X-CSRF-Token": csrf},
        )
        assert response.status_code == (200 if attempt == 0 else 401)


async def test_read_only_role_is_denied(client, app):
    async with app.state.sessionmaker() as db:
        role = Role(code="READ_ONLY", name="Read only", permissions=[])
        user = User(
            email="reader@example.com",
            password_hash=hash_password(TEST_PASSWORD),
            roles=[role],
        )
        db.add(user)
        await db.commit()
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "reader@example.com", "password": TEST_PASSWORD},
    )
    assert response.status_code == 200
    assert response.json()["mfa_required"] is False
    assert (await client.get("/api/v1/dashboard/summary")).status_code == 403


async def test_admin_cannot_disable_mandatory_mfa(client, app, admin_auth):
    response = await client.post(
        "/api/v1/auth/mfa/disable",
        json={
            "password": app.state.test_admin["password"],
            "code": pyotp.TOTP(app.state.test_admin["secret"]).now(),
        },
        headers=admin_auth,
    )
    assert response.status_code == 403
    assert response.json()["code"] == "MFA_REQUIRED_FOR_ADMIN"
