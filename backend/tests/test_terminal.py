"""Exercise the standalone terminal against the isolated ASGI application."""

import asyncio
import importlib.util
import json
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace

import pyotp
import pytest

from app.models import CVERecord, Vulnerability


@pytest.fixture
def cli(tmp_path, monkeypatch):
    path = Path(__file__).resolve().parents[2] / "msti"
    loader = SourceFileLoader("terminal", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("MSTI_PORT", raising=False)
    loader.exec_module(mod)
    return mod


async def test_terminal_api(cli, client, app, monkeypatch, capsys):
    loop = asyncio.get_running_loop()

    class Transport:
        def __init__(self, host, port, timeout):
            assert host == "127.0.0.1"
            if port != 18080:
                raise ConnectionRefusedError()

        def request(self, method, path, body, headers):
            client.cookies.clear()
            self.result = asyncio.run_coroutine_threadsafe(
                client.request(method, path, content=body, headers=headers), loop
            ).result(timeout=10)

        def getresponse(self):
            return SimpleNamespace(
                status=self.result.status_code,
                read=lambda: self.result.content,
                getheader=self.result.headers.get,
            )

        def close(self):
            pass

    monkeypatch.setattr(cli.http.client, "HTTPConnection", Transport)
    admin = app.state.test_admin
    credentials = iter([admin["password"], pyotp.TOTP(admin["secret"]).now()])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(credentials))
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))

    async def run(*args):
        capsys.readouterr()
        await asyncio.to_thread(cli.main, ["--json", *args])
        return json.loads(capsys.readouterr().out)

    assert (await run("doctor"))["health"] == "ready"
    assert (await run("login", admin["email"]))["email"] == admin["email"]
    assert cli.Client(18080).file.stat().st_mode & 0o077 == 0
    assert "csrf_token" not in await run("whoami")
    cve = "CVE-2099-4321"
    async with app.state.sessionmaker() as db:
        db.add(Vulnerability(normalization_key=cve, title="test", cve=CVERecord(cve_id=cve)))
        await db.commit()
    assert (await run("feed"))["total"] == 1
    assert (await run("show", cve))["cve_id"] == cve
    await run("tag", cve, "OWA")
    assert (await run("feed", "--tag", "OWA"))["total"] == 1
    await run("untag", cve, "OWA")
    await run("star", cve)
    assert (await run("favorites"))["total"] == 1
    await run("unstar", cve)
    await run("source", "add", "nvd")
    for kind in ("rh", "osv", "cve"):
        src = await run("source", "add", kind)
        assert src["config"]["cve_ids"] == []
        await asyncio.to_thread(
            cli.Client(18080).call,
            "sources/" + src["id"],
            "PATCH",
            {"config": {"cve_ids": ["CVE-2024-3094"]}},
        )
        auto = await run("source", kind, "auto")
        assert auto["id"] == src["id"] and auto["config"]["cve_ids"] == []
        assert (await run("source", kind, "auto"))["resource_version"] == auto["resource_version"]
        assert cli.complete(["source", kind, "au"]) == ["auto"]
    assert not (await run("source", "nvd", "off"))["enabled"]
    assert (await run("source", "nvd", "interval", "120"))["poll_interval_seconds"] == 120
    assert (await run("tg", "auto", "on", "--yes"))["values"]["telegram.auto_first"]
    assert (await run("tg", "quiet", "23:00", "08:00"))["values"]["telegram.quiet_hours"]["enabled"]
    await run("chat", "add", "-100123", "Test")
    await run("chat", "-100123", "mode", "priority", "--yes")
    await run("chat", "Test", "updates", "on", "--yes")
    assert (await run("chats"))[0]["settings"]["edit_updates"]
    await run("chat", "Test", "on", "--yes")
    assert (await run("preview", cve))[0]["priority"]
    await run("logout")
    assert not cli.Client(18080).file.exists()
    with pytest.raises(cli.Error):
        await run("feed")


def test_completion_and_safety(cli, monkeypatch):
    cli.main(["alias", "news", "feed"])
    assert cli.complete(["ne"]) == ["news"]
    assert "auto" in cli.complete(["tg", ""])
    assert "nvd" in cli.complete(["sync", "n"])
    cli.main(["unalias", "news"])
    assert "news" not in cli.complete([""])
    monkeypatch.setattr(cli, "request", lambda *args, **kw: {"status": "ready", "database": "ok"})
    with pytest.raises(cli.Error):
        cli.discover()
    assert cli.discover(8080) == 8080
    with pytest.raises(cli.Error):
        cli.main(["--port", "8080", "--watch", "5", "send"])
    with pytest.raises(cli.Error):
        cli.choose([{"id": "1"}, {"id": "1"}], ["id"], "1")


def test_ssh_forward_is_local_only(cli, monkeypatch):
    calls = []

    def fake(command, **kw):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="18080\n")

    monkeypatch.setattr(cli.subprocess, "run", fake)
    cli.main(["tunnel", "example@server", "--identity", "my key"])
    assert calls[0][-1] == "cd ~/MSTI && python3 ./msti port"
    assert calls[1][-2:] == ["127.0.0.1:18081:127.0.0.1:18080", "example@server"]
    assert "my key" in calls[1] and "ExitOnForwardFailure=yes" in calls[1]
    with pytest.raises(cli.Error):
        cli.main(["tunnel", "a;bad"])
    assert len(calls) == 2


def test_alias_options(cli, monkeypatch):
    cli.main(["alias", "mail", "feed", "--tag", "OWA", "--limit", "3"])
    monkeypatch.setattr(cli, "discover", lambda port: 8080)
    seen = []

    def capture(self, cmd, a, opt):
        seen.append((cmd, opt.limit, opt.tag))
        return {"items": [], "offset": 0, "total": 0}

    monkeypatch.setattr(cli.Client, "command", capture)
    cli.main(["mail"])
    assert seen == [("feed", 3, ["OWA"])]
    with pytest.raises(cli.Error):
        cli.main(["alias", "bad", "tg", "auto", "on", "--yes"])
