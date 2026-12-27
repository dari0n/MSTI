import json
import socket
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import httpx
import pytest

from app.connectors import builtin as c

CVE = "CVE-2024-3094"
GH = c.GitHubAdvisoriesConnector
URL = "https://example.invalid/fixture"


@pytest.mark.parametrize(
    ("connector", "body"),
    [
        (c.CISAConnector, {"vulnerabilities": [{"cveID": CVE}]}),
        (c.NVDConnector, {"vulnerabilities": [{"cve": {"id": CVE}}]}),
        (c.OSVConnector, {"id": CVE}),
        (
            c.CVEOrgConnector,
            json.loads(
                Path(__file__).with_name("fixtures").joinpath("cve_org_3094.json").read_text()
            ),
        ),
    ],
)
async def test_offline_connectors(connector, body):
    def respond(request):
        if connector is c.NVDConnector:
            assert request.headers["apiKey"] == "fixture"
            assert request.url.params["resultsPerPage"] == "2"
        return httpx.Response(200, json=body)

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        result = await connector().fetch(
            client, {"cve_ids": [CVE, CVE], "results_per_page": 2, "api_key": "fixture"}, {}
        )
        assert [row.cve_id for row in result.records] == [CVE]


@pytest.mark.parametrize("connector", [c.CISAConnector, c.NVDConnector, GH])
async def test_missing_list(connector):
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))
    ) as client:
        with pytest.raises(c.ConnectorError):
            await connector().fetch(client, {}, {})


@pytest.mark.parametrize("fetch", [c.fetch_json, c.fetch_text])
async def test_rate_limit_and_recovery(fetch, monkeypatch):
    sleep = AsyncMock()
    monkeypatch.setattr(c.asyncio, "sleep", sleep)
    responses = iter(
        [
            httpx.Response(429, headers={"retry-after": "500"}),
            httpx.Response(503, headers={"retry-after": "invalid"}),
            httpx.Response(200, json={"ok": True}),
        ]
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: next(responses))
    ) as client:
        result = await fetch(client, URL)
        assert result[1] == 200
    assert [call.args[0] for call in sleep.await_args_list] == [30, 1]


@pytest.mark.parametrize("status", [200, 503])
async def test_json_retry_exhausted(status, monkeypatch):
    sleep = AsyncMock()
    monkeypatch.setattr(c.asyncio, "sleep", sleep)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(status, text="invalid"))
    ) as client:
        with pytest.raises(c.ConnectorError) as error:
            await c.fetch_json(client, URL)
        assert error.value.status == (None if status == 200 else 503)
        assert sleep.await_count == 2


async def test_json_too_large():
    client = AsyncMock()
    response = Mock(status_code=200, content=range(20000001))
    client.request.return_value = response
    with pytest.raises(c.ConnectorError, match="20 MB"):
        await c.fetch_json(client, URL)
    response.json.assert_not_called()


@pytest.mark.parametrize(
    ("config", "checkpoint"),
    [
        ({"advisory_type": "other"}, {}),
        ({"cve_id": "unknown"}, {}),
        ({}, {"modified_since": "invalid"}),
    ],
)
async def test_advisory_config(config, checkpoint):
    with pytest.raises(c.ConnectorError):
        await GH().fetch(None, config, checkpoint)


def test_pagination_contract():
    assert GH.parse_next_cursor('<https://api.github.com/advisories>; rel="prev"') is None
    for link in ('invalid; rel="next"', '<https://api.github.com/advisories>; rel="next"'):
        with pytest.raises(c.ConnectorError):
            GH.parse_next_cursor(link)


@pytest.mark.parametrize("connector", [c.RedHatConnector, c.CVEOrgConnector])
def test_mismatched_vendor_record(connector):
    valid = {"name": CVE, "dataType": "CVE_RECORD", "cveMetadata": {"cveId": CVE}}
    for value in (None, {"dataType": "CVE_RECORD"}, valid):
        with pytest.raises(c.ConnectorError):
            connector().normalize(value, "CVE-2099-1111")


def test_vendor_description_fallback():
    redhat = c.RedHatConnector()
    for details, expected in [("notice", "notice"), ([], "fallback")]:
        result = redhat.normalize(
            {"name": CVE, "details": details, "bugzilla": {"description": "fallback"}}
        )
        assert expected in result.summary and result.cvss_score is None
    for value in ({}, {"ghsa_id": "GHSA-1234-1234-1234", "cve_id": "bad"}):
        with pytest.raises(c.ConnectorError):
            GH().normalize(value)


def test_bad_configuration():
    assert c.parse_datetime("yesterday") is None
    with pytest.raises(c.ConnectorError):
        c.config_int({"n": "no"}, "n", 1, 1, 2)
    with pytest.raises(c.ConnectorError):
        c.config_cve_ids({"cve_ids": []})
    for config in (
        {"feed_url": "https://example.invalid:bad"},
        {"allowed_hosts": []},
        {"allowed_hosts": ["invalid!"]},
    ):
        with pytest.raises(c.ConnectorError):
            c.feed_settings(config)


async def test_dns_failure(monkeypatch):
    monkeypatch.setattr(c.socket, "getaddrinfo", Mock(side_effect=socket.gaierror()))
    with pytest.raises(c.ConnectorError, match="Cannot resolve"):
        await c.ensure_public_dns("example.invalid")
    await c.ensure_public_dns("192.0.2.1")


def test_feed_id_fallbacks():
    assert c.feed_entry_id({}, "RHSA-2025:1234", "") == "RHSA-2025:1234"
    assert c.feed_entry_id({}, "notice", URL) == URL
    assert c.feed_entry_id({}, "notice", "").startswith("feed:")
    with pytest.raises(c.ConnectorError):
        c.RSSAtomConnector().parse("<html></html>")


async def test_nvd_fixed_window():
    queries = []

    def respond(request):
        queries.append(request.url.params)
        return httpx.Response(
            200, json={"totalResults": 2, "vulnerabilities": [{"cve": {"id": CVE}}]}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        first = await c.NVDConnector().fetch(client, {}, {})
        second = await c.NVDConnector().fetch(client, {}, first.checkpoint)
        assert [q["startIndex"] for q in queries] == ["0", "1"]
        assert queries[0]["lastModEndDate"] == queries[1]["lastModEndDate"]
        assert set(second.checkpoint) == {"window_start"}
