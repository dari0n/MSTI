import json
import os
from copy import deepcopy
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select

from app.connectors.builtin import (
    ConnectorError,
    RedHatConnector,
    RSSAtomConnector,
    ensure_public_dns,
    feed_settings,
)
from app.models.intelligence import (
    CVERecord,
    SourceItem,
    Vulnerability,
    VulnerabilitySnapshot,
)
from app.schemas.intelligence import SourceCreate
from app.services.intelligence import create_source, ingest_record

FIXTURES = Path(__file__).parent / "fixtures"
LIVE_ENABLED = os.getenv("MAILSEC_LIVE_SOURCE_TESTS") == "1"
live = pytest.mark.live


def fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def fixture_json(name: str) -> dict:
    return json.loads(fixture_text(name))


def test_rss_splits_multi_cve_entry_and_retains_advisory_identity():
    records = RSSAtomConnector().parse(fixture_text("rss_feed.xml"))

    assert len(records) == 3
    assert [record.cve_id for record in records] == [
        "CVE-2050-00001",
        "CVE-2050-00002",
        None,
    ]
    assert records[0].external_id == "RHSA-2050:0001#CVE-2050-00001"
    assert records[1].external_id == "RHSA-2050:0001#CVE-2050-00002"
    assert records[2].external_id == "RHSA-2050:0002"
    assert records[0].summary == (
        "First paragraph.\nSecond line for CVE-2050-00001 and CVE-2050-00002."
    )
    assert "<p>" not in records[0].summary
    assert records[0].published_at is not None
    assert records[0].published_at.year == 2050


def test_rss_max_entries_limits_feed_entries_before_cve_expansion():
    records = RSSAtomConnector().parse(fixture_text("rss_feed.xml"), max_entries=1)

    assert len(records) == 2
    assert all(record.external_id.startswith("RHSA-2050:0001#") for record in records)


def test_atom_uses_html_content_when_summary_is_absent():
    records = RSSAtomConnector().parse(fixture_text("atom_feed.xml"))

    assert len(records) == 1
    assert records[0].cve_id == "CVE-2050-00004"
    assert records[0].summary == "Atom content with plain text conversion."
    assert records[0].modified_at is not None
    assert records[0].modified_at.year == 2050


@pytest.mark.parametrize("content", ["<rss><channel><item>", "not a feed"])
def test_rss_rejects_malformed_or_unrecognized_content(content):
    with pytest.raises(ConnectorError):
        RSSAtomConnector().parse(content)


async def test_rss_conditional_requests_and_304_checkpoint(monkeypatch):
    requests = []

    async def public_dns(host):
        assert host == "security.access.redhat.com"

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(
                200,
                text=fixture_text("rss_feed.xml"),
                headers={"ETag": '"feed-1"', "Last-Modified": "Wed, 02 Jan 2050 03:04:05 GMT"},
            )
        return httpx.Response(304)

    monkeypatch.setattr("app.connectors.builtin.ensure_public_dns", public_dns)
    connector = RSSAtomConnector()
    config = {"max_entries": 2}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        first = await connector.fetch(client, config, {})
        second = await connector.fetch(client, config, first.checkpoint)

    assert first.checkpoint == {
        "etag": '"feed-1"',
        "last_modified": "Wed, 02 Jan 2050 03:04:05 GMT",
    }
    assert second.status == 304
    assert second.records == []
    assert second.checkpoint == first.checkpoint
    assert requests[1].headers["If-None-Match"] == '"feed-1"'
    assert requests[1].headers["If-Modified-Since"] == "Wed, 02 Jan 2050 03:04:05 GMT"


@pytest.mark.parametrize(
    "changes",
    [
        {"feed_url": "http://security.access.redhat.com/feed.xml"},
        {"feed_url": "https://user:pass@security.access.redhat.com/feed.xml"},
        {"feed_url": "https://security.access.redhat.com:8443/feed.xml"},
        {"feed_url": "https://example.com/feed.xml"},
        {"feed_url": "https://127.0.0.1/feed.xml", "allowed_hosts": ["127.0.0.1"]},
        {"max_entries": 0},
        {"max_entries": 201},
    ],
)
def test_feed_settings_reject_unsafe_or_invalid_configuration(changes):
    config = {
        "feed_url": "https://security.access.redhat.com/data/meta/v1/rhsa.rss",
        "allowed_hosts": ["security.access.redhat.com"],
        "max_entries": 50,
        **changes,
    }

    with pytest.raises(ConnectorError):
        feed_settings(config)


async def test_dns_resolution_rejects_non_public_addresses(monkeypatch):
    def private_address(host, port, type):
        return [(2, 1, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr("app.connectors.builtin.socket.getaddrinfo", private_address)

    with pytest.raises(ConnectorError, match="non-public"):
        await ensure_public_dns("vendor.example")


async def test_rss_redirect_is_not_followed(monkeypatch):
    async def public_dns(host):
        pass

    async def no_sleep(delay):
        pass

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://example.com/private"})

    monkeypatch.setattr("app.connectors.builtin.ensure_public_dns", public_dns)
    monkeypatch.setattr("app.connectors.builtin.asyncio.sleep", no_sleep)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=False
    ) as client:
        with pytest.raises(ConnectorError, match="302"):
            await RSSAtomConnector().fetch(client, {}, {})


async def test_rss_rejects_oversized_payload(monkeypatch):
    async def public_dns(host):
        pass

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 5_000_001)

    monkeypatch.setattr("app.connectors.builtin.ensure_public_dns", public_dns)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ConnectorError, match="exceeds 5 MB"):
            await RSSAtomConnector().fetch(client, {}, {})


def test_redhat_fixture_extracts_metrics_weaknesses_products_and_cpe22():
    record = RedHatConnector().normalize(fixture_json("redhat_cve.json"))

    assert record.cve_id == "CVE-2050-00003"
    assert record.cvss_score == 8.8
    assert record.cvss_version == "3.1"
    assert record.cvss_source == "Red Hat"
    assert record.cwe_ids == ["CWE-415", "CWE-416"]
    assert "Red Hat statement:" in record.summary
    fixed, state = record.products
    assert fixed["patch_status"] == "PATCH_AVAILABLE"
    assert fixed["conditions"]["fix_state"] == "Fixed"
    assert fixed["conditions"]["advisory"] == "RHSA-2050:0003"
    assert fixed["cpe23"] == ""
    assert fixed["conditions"]["cpe"] == "cpe:/o:redhat:enterprise_linux:9"
    assert state["conditions"]["package_name"] == "openssl"
    assert state["conditions"]["fix_state"] == "Not affected"
    assert state["cpe23"] == ""


async def test_vendor_framework_fetches_explicit_cve_records():
    requested = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(200, json=fixture_json("redhat_cve.json"))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await RedHatConnector().fetch(client, {"cve_ids": ["cve-2050-00003"]}, {})

    assert len(result.records) == 1
    assert requested == [
        "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2050-00003.json"
    ]


async def test_rss_ingestion_is_deduplicated_and_exposes_cves_and_advisories(
    client, app, admin_auth
):
    async with app.state.sessionmaker() as db:
        source = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="Vendor feed", type="RSS_ATOM"),
            app.state.test_admin["id"],
        )
        records = RSSAtomConnector().parse(fixture_text("rss_feed.xml"))
        for record in records:
            await ingest_record(db, source, record)
        await db.commit()
        for record in records:
            await ingest_record(db, source, record)
        await db.commit()

        assert await db.scalar(select(func.count()).select_from(SourceItem)) == 3
        assert await db.scalar(select(func.count()).select_from(Vulnerability)) == 3
        assert await db.scalar(select(func.count()).select_from(VulnerabilitySnapshot)) == 3

    response = await client.get("/api/v1/vulnerabilities?q=CVE-2050-00001")
    assert response.status_code == 200
    assert response.json()["items"][0]["sources"] == ["RSS_ATOM"]
    response = await client.get("/api/v1/vulnerabilities?q=RHSA-2050:0002")
    assert response.json()["items"][0]["record_type"] == "ADVISORY"
    assert response.json()["items"][0]["cve_id"] is None


async def test_redhat_cvss_does_not_replace_authoritative_cve_org_score(app):
    async with app.state.sessionmaker() as db:
        official = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="CVE.org", type="CVE_ORG"),
            app.state.test_admin["id"],
        )
        redhat = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="Red Hat", type="RED_HAT_CVE"),
            app.state.test_admin["id"],
        )
        vendor_record = RedHatConnector().normalize(fixture_json("redhat_cve.json"))
        official_record = deepcopy(vendor_record)
        official_record.cvss_score = 9.1
        official_record.cvss_source = "CVE.org:example"
        await ingest_record(db, official, official_record)
        await ingest_record(db, redhat, vendor_record)
        await db.commit()
        cve = await db.scalar(select(CVERecord).where(CVERecord.cve_id == "CVE-2050-00003"))
        assert float(cve.cvss_score) == 9.1
        assert cve.cvss_source == "CVE.org:example"


async def test_source_api_validates_rss_and_redhat_and_preserves_partial_config(client, admin_auth):
    response = await client.post(
        "/api/v1/sources",
        json={
            "name": "Unsafe feed",
            "type": "RSS_ATOM",
            "config": {"feed_url": "http://example.com/feed"},
        },
        headers=admin_auth,
    )
    assert response.status_code == 422
    response = await client.post(
        "/api/v1/sources",
        json={"name": "Red Hat", "type": "RED_HAT_CVE", "config": {"cve_ids": ["invalid"]}},
        headers=admin_auth,
    )
    assert response.status_code == 422
    response = await client.post(
        "/api/v1/sources",
        json={"name": "Vendor feed", "type": "RSS_ATOM", "config": {"max_entries": 5}},
        headers=admin_auth,
    )
    assert response.status_code == 201
    source = response.json()
    assert source["base_url"].startswith("https://security.access.redhat.com/")
    assert source["config"]["max_entries"] == 5
    response = await client.patch(
        f"/api/v1/sources/{source['id']}",
        json={"config": {"max_entries": 7}},
        headers=admin_auth,
    )
    assert response.status_code == 200
    assert response.json()["config"]["allowed_hosts"] == ["security.access.redhat.com"]
    assert response.json()["config"]["max_entries"] == 7


@live
@pytest.mark.skipif(not LIVE_ENABLED, reason="Set MAILSEC_LIVE_SOURCE_TESTS=1 for live smoke tests")
async def test_live_redhat_public_record():
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as client:
        result = await RedHatConnector().fetch(client, {"cve_ids": ["CVE-2024-3094"]}, {})

    assert result.status == 200
    assert len(result.records) == 1
    assert result.records[0].cve_id == "CVE-2024-3094"
    assert result.records[0].summary


@live
@pytest.mark.skipif(not LIVE_ENABLED, reason="Set MAILSEC_LIVE_SOURCE_TESTS=1 for live smoke tests")
async def test_live_redhat_rhsa_rss():
    from unittest.mock import patch

    import feedparser

    connector = RSSAtomConnector()
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as client:
        with patch.object(connector, "parse", wraps=connector.parse) as parse:
            result = await connector.fetch(client, {"max_entries": 2}, {})

    assert result.status == 200
    parse.assert_called_once()
    # RHSA covers only the last three days. Check the same response, even on quiet days.
    raw = feedparser.parse(parse.call_args.args[0])
    assert raw.version == "rss20" and not raw.bozo
    assert raw.feed.title == "Red Hat Security Errata"
    assert raw.feed.get("updated") or raw.feed.get("published")
    # A single RSS item may expand to multiple records, one per CVE.
    expected = [entry.link.strip() for entry in raw.entries[:2]]
    assert all(record.url for record in result.records)
    assert list(dict.fromkeys(r.url for r in result.records)) == list(dict.fromkeys(expected))
    assert len(result.records) >= len(expected)
    if not expected:
        assert not result.records
        assert "<item" not in parse.call_args.args[0]


@pytest.mark.parametrize("case", ["proxy", "custom", "private", "no_proxy", "direct"])
async def test_rss_proxy_dns_scope(monkeypatch, case):
    import socket
    from unittest.mock import Mock

    from app.connectors import builtin

    proxy = "http://proxy.invalid:8080"
    env = {} if case == "direct" else {"https": proxy}
    if case == "no_proxy":
        env["no"] = "security.access.redhat.com"
    monkeypatch.setattr(builtin, "getproxies_environment", lambda: env)
    dns = Mock(side_effect=socket.gaierror())
    if case == "private":
        dns = Mock(return_value=[(2, 1, 6, "", ("127.0.0.1", 443))])
    monkeypatch.setattr(builtin.socket, "getaddrinfo", dns)
    config = {"feed_url": "https://security.access.redhat.com/custom"} if case == "custom" else {}
    calls = []

    def respond(request):
        calls.append(str(request.url))
        return httpx.Response(200, text=fixture_text("rss_feed.xml"))

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as caller:
        factory = Mock(return_value=httpx.AsyncClient(transport=httpx.MockTransport(respond)))
        monkeypatch.setattr(builtin.httpx, "AsyncClient", factory)
        if case == "proxy":
            result = await RSSAtomConnector().fetch(caller, config, {})
            assert result.records and calls == [builtin.DEFAULT_RSS_URL]
            factory.assert_called_once_with(
                proxy=proxy, timeout=caller.timeout, follow_redirects=False
            )
        else:
            with pytest.raises(ConnectorError):
                await RSSAtomConnector().fetch(caller, config, {})
            factory.assert_not_called()
            assert not calls
            await factory.return_value.aclose()
