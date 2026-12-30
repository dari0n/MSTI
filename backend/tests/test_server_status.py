from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from app.models.base import utcnow
from app.models.intelligence import Source, SourceHealth
from app.services import server_status as status
from app.tasks.celery_app import Redis, record_dispatch


async def test_status_requires_login(client):
    assert (await client.get("/api/v1/system/status")).status_code == 401


async def test_operational_snapshot(app, client, admin_auth, monkeypatch):
    async with app.state.sessionmaker() as db:
        db.add(
            Source(
                name="Private source",
                type="CISA_KEV",
                base_url="https://example.org",
                health=SourceHealth(
                    status="RUNNING", last_started_at=utcnow() - timedelta(minutes=11)
                ),
            )
        )
        await db.commit()
    conn = MagicMock()
    monkeypatch.setattr(status.Redis, "from_url", lambda *a, **kw: conn)
    conn.__aenter__.return_value = MagicMock()
    pipe = conn.__aenter__.return_value.pipeline.return_value
    pipe.execute = AsyncMock(return_value=[2, status.TTL - 10, 0, -2])
    result = await client.get("/api/v1/system/status", headers=admin_auth)
    assert result.headers["cache-control"] == "no-store"
    assert (
        "Private source" not in result.text
        and app.state.settings.telegram_bot_token not in result.text
    )
    data = result.json()
    assert data["sources"]["stalled"] == 1
    assert data["queues"] == {
        "celery": {"waiting": 2, "age": 10},
        "publications": {"waiting": 0, "age": None},
    }
    pipe.execute.side_effect = TimeoutError()
    assert await status.broker_status("redis://example.org") is None


def test_resource_fallback(monkeypatch):
    monkeypatch.setattr(Path, "read_text", lambda self: "MemTotal: 20 kB\nMemAvailable: 4 kB")
    assert status.resources()["memory"]["MemAvailable"] == 4096
    monkeypatch.setattr(Path, "read_text", lambda self: "")
    assert status.resources()["memory"] is None


def test_dispatch_pulse(monkeypatch):
    conn = MagicMock()
    monkeypatch.setattr(Redis, "from_url", lambda *a, **kw: conn)
    record_dispatch(SimpleNamespace(name="mailsec.publication.deliver"))
    conn.__enter__.assert_not_called()
    sender = SimpleNamespace(name="mailsec.sources.dispatch")
    record_dispatch(sender)
    setter = conn.__enter__.return_value.set
    setter.assert_called_once_with("msti:pulse:celery", "ok", ex=status.TTL)
    setter.side_effect = OSError()
    record_dispatch(sender)
