import asyncio
import socket
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from pydantic import ValidationError

from app.connectors import builtin
from app.core.config import Settings
from app.services.source_transport import source_client

PROXY = "socks5h://127.0.0.1:9050"
ROOT = "/api/v1/sources"


@pytest.mark.parametrize(
    "value",
    [
        "https://example.invalid:443",
        "socks5h://tor",
        "socks5h://tor:70000",
        "socks5h://a:b@tor:9050",
        "socks5h://tor:9050/path",
    ],
)
def test_proxy_validation(value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, tor_proxy=value)


async def test_socks_handshake_and_no_fallback(monkeypatch):
    # Reject the connection before TLS. No outbound connection or DNS is needed.
    destinations = []

    async def proxy(reader, writer):
        try:
            greeting = await reader.readexactly(3)
            writer.write(bytes([5, 0]))
            await writer.drain()
            connect = await reader.readexactly(5)
            name = await reader.readexactly(connect[4])
            port = int.from_bytes(await reader.readexactly(2), "big")
            destinations.append((greeting, connect[:4], name, port))
            writer.write(bytes([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(proxy, "127.0.0.1", 0)
    async with server:
        port = server.sockets[0].getsockname()[1]
        settings = Settings(_env_file=None, tor_proxy=f"socks5h://127.0.0.1:{port}")
        dns = Mock(side_effect=AssertionError("unexpected local DNS"))
        monkeypatch.setattr(socket, "getaddrinfo", dns)
        monkeypatch.setenv("NO_PROXY", "*")
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        async with source_client(settings, "CVE_ORG", {"use_tor": True}) as client:
            assert not client.trust_env and not client.follow_redirects
            with pytest.raises(httpx.HTTPError):
                await asyncio.wait_for(client.get(builtin.CVEOrgConnector.endpoint), 5)
        assert destinations == [(bytes([5, 1, 0]), bytes([5, 1, 0, 3]), b"cveawg.mitre.org", 443)]
        dns.assert_not_called()


async def test_route_configuration_errors(app, client, admin_auth, monkeypatch):
    monkeypatch.setattr(app.state.settings, "tor_proxy", "")

    async def create(kind, config):
        response = await client.post(
            ROOT, json={"type": kind, "name": "test", "config": config}, headers=admin_auth
        )
        assert response.status_code == 422
        return response.json()["code"]

    assert await create("OSV", {"use_tor": True}) == "TOR_UNAVAILABLE"
    assert await create("OSV", {"use_tor": "false"}) == "INVALID_ROUTE"
    assert await create("OSV", {"tor_proxy": PROXY}) == "INVALID_SOURCE_CONFIG"
    monkeypatch.setattr(app.state.settings, "tor_proxy", PROXY)
    assert (
        await create(
            "RSS_ATOM", {"use_tor": True, "feed_url": "https://security.access.redhat.com/custom"}
        )
        == "TOR_ENDPOINT"
    )


@pytest.mark.parametrize(
    ("kind", "secret"), [("NVD_CVE", "api_key"), ("GITHUB_ADVISORIES", "token")]
)
async def test_key_omitted_and_restored(app, client, admin_auth, monkeypatch, kind, secret):
    monkeypatch.setattr(app.state.settings, "tor_proxy", PROXY)
    result = await client.post(
        ROOT,
        headers=admin_auth,
        json={"name": "Test", "type": kind, "config": {secret: "private-fixture", "use_tor": True}},
    )
    assert result.status_code == 201
    assert "private-fixture" not in result.text and PROXY not in result.text
    data = result.json()
    assert data["tor_configured"] and data["config"]["use_tor"]
    url = ROOT + "/" + data["id"]
    fetch = AsyncMock(return_value=builtin.FetchResult([], 200))
    monkeypatch.setattr(builtin.CONNECTORS[kind], "fetch", fetch)
    assert (await client.post(url + "/sync", headers=admin_auth)).json()["status"] == "SUCCEEDED"
    assert secret not in fetch.await_args.args[1]
    monkeypatch.setattr(app.state.settings, "tor_proxy", "")
    failed = await client.post(url + "/sync", headers=admin_auth)
    assert failed.json()["status"] == "FAILED" and "Tor" in failed.json()["error"]
    assert fetch.await_count == 1
    assert (await client.get(url)).json()["health"]["next_run_at"]
    updated = await client.patch(url, headers=admin_auth, json={"config": {"use_tor": False}})
    assert updated.status_code == 200 and "private-fixture" not in updated.text
    assert (await client.post(url + "/sync", headers=admin_auth)).json()["status"] == "SUCCEEDED"
    assert fetch.await_args.args[1][secret] == "private-fixture"


async def test_builtin_rss_uses_selected_transport(monkeypatch):
    dns = AsyncMock(side_effect=AssertionError("unexpected DNS"))
    monkeypatch.setattr(builtin, "ensure_public_dns", dns)

    def respond(request):
        assert str(request.url) == builtin.DEFAULT_RSS_URL
        return httpx.Response(304)

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as caller:
        result = await builtin.RSSAtomConnector().fetch(caller, {"use_tor": True}, {})
        assert result.status == 304
        with pytest.raises(builtin.ConnectorError):
            await builtin.RSSAtomConnector().fetch(
                caller,
                {"use_tor": True, "feed_url": "https://security.access.redhat.com/custom"},
                {},
            )
    dns.assert_not_called()


async def test_proxy_failure_does_not_expose_address(app, client, admin_auth, monkeypatch):
    monkeypatch.setattr(app.state.settings, "tor_proxy", PROXY)
    created = await client.post(
        ROOT,
        headers=admin_auth,
        json={"name": "Test", "type": "CISA_KEV", "config": {"use_tor": True}},
    )
    url = ROOT + "/" + created.json()["id"]
    fetch = AsyncMock(side_effect=builtin.ConnectorError("upstream " + PROXY, 503))
    monkeypatch.setattr(builtin.CONNECTORS["CISA_KEV"], "fetch", fetch)
    result = await client.post(url + "/sync", headers=admin_auth)
    assert result.json()["status"] == "FAILED" and "503" in result.text and PROXY not in result.text
    assert fetch.await_count == 1
