import sys

import pytest
from sqlalchemy import select

from app import cli
from app.models.auth import AuthSession, MFACredential, TelegramUserLink


@pytest.fixture
def invoke(app, monkeypatch):
    monkeypatch.setattr(cli, "get_settings", lambda: app.state.settings)

    async def command(*args):
        monkeypatch.setattr(sys, "argv", ["mailsec", *args])
        await cli.run()

    return command


async def test_bootstrap_enrollment(invoke, monkeypatch, capsys):
    args = ("bootstrap-admin", "--email", "new@example.org")
    monkeypatch.setenv("MAILSEC_BOOTSTRAP_PASSWORD", "short")
    with pytest.raises(RuntimeError, match="at least 12"):
        await invoke(*args)
    password = "fixture-only-long-password"
    monkeypatch.setenv("MAILSEC_BOOTSTRAP_PASSWORD", password)
    await invoke(*args)
    assert password not in capsys.readouterr().out
    with pytest.raises(RuntimeError, match="already exists"):
        await invoke(*args)


async def test_reset_revokes_login(invoke, app, client, admin_auth):
    assert (await client.get("/api/v1/auth/me", headers=admin_auth)).status_code == 200
    await invoke("reset-mfa", "--email", app.state.test_admin["email"])
    assert (await client.get("/api/v1/auth/me", headers=admin_auth)).status_code == 401
    async with app.state.sessionmaker() as db:
        credential = await db.scalar(select(MFACredential))
        assert not credential.enabled and not credential.recovery_code_hashes
        assert credential.secret_ciphertext is None
        assert await db.scalar(select(AuthSession).where(AuthSession.revoked_at.is_(None))) is None


async def test_link_account(invoke, app):
    args = ("link-telegram-user", "--telegram-user-id", "987", "--email")
    with pytest.raises(RuntimeError, match="User not found"):
        await invoke(*args, "missing@example.org")
    await invoke(*args, app.state.test_admin["email"])
    async with app.state.sessionmaker() as db:
        link = await db.scalar(select(TelegramUserLink))
        assert link.telegram_user_id == 987 and link.user_id == app.state.test_admin["id"]
