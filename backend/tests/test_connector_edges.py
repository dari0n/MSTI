from unittest.mock import AsyncMock

import httpx
import pytest

from app.connectors import builtin as b
from app.core.config import Settings


@pytest.mark.parametrize("fetch", [b.fetch_text, b.fetch_json])
async def test_three_rate_limits_preserve_status(fetch, monkeypatch):
    requests = []

    def limit(request):
        requests.append(request)
        return httpx.Response(429, headers={"retry-after": "7"})

    pause = AsyncMock()
    monkeypatch.setattr(b.asyncio, "sleep", pause)
    async with httpx.AsyncClient(transport=httpx.MockTransport(limit)) as client:
        with pytest.raises(b.ConnectorError) as err:
            await fetch(client, "https://example.invalid")
    assert err.value.status == 429 and len(requests) == 3
    assert [call.args for call in pause.await_args_list] == [(7,), (7,)]


async def test_nvd_bounds_and_premature_empty_page():
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"totalResults": 3, "vulnerabilities": []})
        )
    ) as client:
        with pytest.raises(b.ConnectorError, match="Empty NVD page"):
            await b.NVDConnector().fetch(client, {}, {"next_cursor": 1})
    match = {"criteria": "cpe:2.3:a:sample:app:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.5"}
    result = b.NVDConnector().normalize(
        {"id": "CVE-2099-1001", "configurations": [{"nodes": [{"cpeMatch": [match]}]}]}
    )
    assert result.products[0]["version_ranges"][0]["end_excluding"] == "1.5"


def test_optional_vendor_metadata():
    cve = "CVE-2099-1001"
    data = {
        "dataType": "CVE_RECORD",
        "cveMetadata": {"cveId": cve},
        "containers": {"cna": {"affected": [{"vendor": "V", "product": "P"}]}},
    }
    assert "container_provider" not in b.CVEOrgConnector().normalize(data).products[0]["conditions"]
    with pytest.raises(NotImplementedError):
        b.VendorCVEConnector().normalize({})
    row = {"product_name": "Fixture", "cpe": "cpe:2.3:a:vendor:app:*"}
    products = (
        b.RedHatConnector()
        .normalize({"name": cve, "affected_release": [row], "package_state": [row]})
        .products
    )
    assert len(products) == 2 and all(
        p["cpe23"] == row["cpe"] and "cpe" not in p["conditions"] for p in products
    )


async def test_feed_boundaries(monkeypatch):
    with pytest.raises(ValueError, match="Invalid Tor proxy URL"):
        Settings.validate_tor_proxy("socks5h://localhost:bad")
    with pytest.raises(b.ConnectorError, match="invalid host"):
        b.normalize_host("a" * 64 + ".org")
    ip = "8.8.8.8"
    assert b.feed_settings({"feed_url": "https://" + ip, "allowed_hosts": [ip]})[1] == ip
    monkeypatch.setattr(
        b.socket, "getaddrinfo", lambda *a, **kw: [(None, None, None, None, (ip, 443))]
    )
    await b.ensure_public_dns("example.org")
    rss = (
        '<rss version="2.0"><channel><item><guid>'
        + "a" * 250
        + "</guid><title>CVE-2099-1001</title></item></channel></rss>"
    )
    records = b.RSSAtomConnector().parse(rss)
    assert records[0].external_id.startswith("feed:") and len(records[0].external_id) == 69
