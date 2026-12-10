from pathlib import Path

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient

from app.cli import seed_admin
from app.core.config import Settings
from app.main import create_app
from app.models import Base

TEST_PASSWORD = "test-only-strong-password-123"


@pytest.fixture
async def app(tmp_path: Path):
    settings = Settings(
        _env_file=None,
        environment="test",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'test.db'}",
        secret_key="test-secret-key-with-at-least-32-characters",
        allowed_hosts="testserver",
        telegram_bot_token="123456:TEST_TOKEN",
        telegram_webhook_secret="test-webhook-secret",
    )
    application = create_app(settings)
    async with application.state.engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    async with application.state.sessionmaker() as db:
        user, secret, recovery_codes = await seed_admin(
            db, settings, "admin@example.com", TEST_PASSWORD
        )
        application.state.test_admin = {
            "id": user.id,
            "email": user.email,
            "password": TEST_PASSWORD,
            "secret": secret,
            "recovery_codes": recovery_codes,
        }
    yield application
    await application.state.engine.dispose()


@pytest.fixture
async def client(app):
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as test_client:
        yield test_client


@pytest.fixture
async def admin_auth(client, app):
    admin = app.state.test_admin
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": admin["email"], "password": admin["password"]},
    )
    assert response.status_code == 200
    csrf = response.json()["csrf_token"]
    response = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"code": pyotp.TOTP(admin["secret"]).now()},
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 200
    return {"X-CSRF-Token": response.json()["csrf_token"]}
