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


async def test_first_login_enrollment(client, app, admin_auth):
    async with app.state.sessionmaker() as db:
        from app.cli import seed_admin

        await seed_admin(
            db,
            app.state.settings,
            "new-admin@example.com",
            TEST_PASSWORD,
            require_enrollment=True,
        )
    await client.post("/api/v1/auth/logout", headers=admin_auth)
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "new-admin@example.com", "password": TEST_PASSWORD},
    )
    assert response.status_code == 200
    assert response.json()["mfa_setup_required"] is True
    csrf = response.json()["csrf_token"]
    assert (await client.get("/api/v1/dashboard/summary")).status_code == 401
    response = await client.post("/api/v1/auth/mfa/enroll", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    secret = response.json()["secret"]
    assert response.json()["otpauth_url"].startswith("otpauth://totp/")
    response = await client.post(
        "/api/v1/auth/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now()},
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 200
    assert len(response.json()["recovery_codes"]) == 8
    assert response.json()["user"]["mfa_enabled"] is True
    assert (await client.get("/api/v1/dashboard/summary")).status_code == 200


async def test_mfa_reset_requires_password_and_reenrollment(client, app, admin_auth):
    admin = app.state.test_admin
    response = await client.post(
        "/api/v1/auth/mfa/reset",
        json={"password": "wrong", "reason": "Lost authenticator device"},
        headers=admin_auth,
    )
    assert response.status_code == 401
    response = await client.post(
        "/api/v1/auth/mfa/reset",
        json={"password": admin["password"], "reason": "Lost authenticator device"},
        headers=admin_auth,
    )
    assert response.status_code == 200
    new_secret = response.json()["secret"]
    assert new_secret != admin["secret"]
    assert (await client.get("/api/v1/dashboard/summary")).status_code == 401
    response = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"code": pyotp.TOTP(admin["secret"]).now()},
        headers=admin_auth,
    )
    assert response.status_code == 409
    response = await client.post(
        "/api/v1/auth/mfa/confirm",
        json={"code": pyotp.TOTP(new_secret).now()},
        headers=admin_auth,
    )
    assert response.status_code == 200
    assert len(response.json()["recovery_codes"]) == 8
    assert (await client.get("/api/v1/dashboard/summary")).status_code == 200
    response = await client.get("/api/v1/audit")
    assert response.status_code == 200
    reset_entries = [item for item in response.json() if item["action"] == "auth.mfa.reset"]
    assert reset_entries
    assert new_secret not in str(reset_entries)
    async with app.state.sessionmaker() as db:
        from sqlalchemy import func, select

        from app.models.auth import AuthSession

        active = await db.scalar(
            select(func.count())
            .select_from(AuthSession)
            .where(AuthSession.user_id == admin["id"], AuthSession.revoked_at.is_(None))
        )
        assert active == 1


async def test_mfa_state_transitions_and_deactivation(client, app, admin_auth):
    from app.models.auth import User

    base = "/api/v1/auth/mfa/"
    admin = app.state.test_admin

    async def post(path, status, **body):
        res = await client.post(base + path, headers=admin_auth, json=body)
        assert res.status_code == status, res.text

    await post("enroll", 409)
    await post("confirm", 409, code="invalid")
    async with app.state.sessionmaker() as db:
        user = await db.get(User, admin["id"])
        user.roles = []
        await db.commit()
        code = admin["recovery_codes"][0]
        await post("disable", 401, password="wrong", code=code)
        await post("disable", 401, password=admin["password"], code="invalid")
        await post("disable", 204, password=admin["password"], code=code)
        await post("disable", 409, password=admin["password"], code=code)
        await post("reset", 409, password=admin["password"], reason="reset fixture")
        await db.refresh(user, ["mfa"])
        assert not user.mfa.enabled and not user.mfa.recovery_code_hashes
        await db.delete(user.mfa)
        await db.commit()
        await post("enroll", 200)
        await post("confirm", 401, code="invalid")
        user.is_active = False
        await db.commit()
        assert (await client.get("/api/v1/auth/me")).status_code == 401


async def test_mfa_replay_counter(app):
    import pyotp

    from app.services.auth import SecretBox, load_user, verify_mfa_code

    async with app.state.sessionmaker() as db:
        credential = (await load_user(db, app.state.test_admin["id"])).mfa
        box = SecretBox(app.state.settings.secret_key)
        code = pyotp.TOTP(app.state.test_admin["secret"]).now()
        ok, counter, _ = verify_mfa_code(credential, box, code)
        assert ok
        credential.last_totp_counter = counter
        assert not verify_mfa_code(credential, box, code)[0]
        assert not verify_mfa_code(credential, box, "12345678")[0]
