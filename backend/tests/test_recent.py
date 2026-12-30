import json
from unittest.mock import AsyncMock

import httpx
import pytest

from app.connectors import builtin, recent

FIRST = "CVE-2026-10001"
SECOND = "CVE-2026-10002"
THIRD = "CVE-2026-10003"


async def test_osv_incremental(monkeypatch):
    monkeypatch.setattr(recent, "BATCH", 1)
    index = [(FIRST, 1), (SECOND, 1)]
    details = []

    def handle(request):
        if str(request.url) == recent.OSV_INDEX:
            rows = ["1,Go/GO-123", *(f"{t},GIT/{k}" for k, t in index)]
            return httpx.Response(200, text="\n".join(rows))
        key = request.url.path.split("/")[-1]
        details.append(key)
        return httpx.Response(200, json={"id": key})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        connector = builtin.OSVConnector()
        result = await connector.fetch(client, {}, None)
        assert details == [FIRST]
        result = await connector.fetch(client, {}, result.checkpoint)
        assert result.records == []
        index[:0] = [(THIRD, 2), (SECOND, 2), (THIRD, 1)]
        result = await connector.fetch(client, {}, result.checkpoint)
        assert result.checkpoint["next_cursor"]
        result = await connector.fetch(client, {}, result.checkpoint)
        assert not result.checkpoint["next_cursor"]
        assert details == [FIRST, THIRD, SECOND]


async def test_cve_delta(monkeypatch):
    group = {
        "fetchTime": "a",
        "new": [{"cveId": FIRST}],
        "updated": [{"cveId": SECOND, "dateUpdated": "b"}],
    }
    body = json.dumps([group | {"padding": "x" * 70000}])

    def handle(request):
        if str(request.url) == recent.CVE_INDEX:
            return httpx.Response(200, text=body)
        key = request.url.path.split("/")[-1]
        return httpx.Response(
            200, json={"dataType": "CVE_RECORD", "cveMetadata": {"cveId": key, "state": "REJECTED"}}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        result = await builtin.CVEOrgConnector().fetch(client, {}, {})
        assert result.checkpoint["seen"] == {FIRST: "a", SECOND: "b"}
        assert all(r.cve_status == "REJECTED" for r in result.records)
        body = "[{"
        with pytest.raises(ValueError, match="Incomplete"):
            await recent.changes(client, recent.cve)
        body = "[]"
        with pytest.raises(builtin.ConnectorError, match="No CVEs"):
            await recent.changes(client, recent.cve)
        monkeypatch.setattr(recent, "MAX_BYTES", 1)
        with pytest.raises(ValueError, match="read limit"):
            await recent.changes(client, recent.osv)


async def test_redhat_index_and_limits(monkeypatch):
    rows = [{"CVE": FIRST}, {"CVE": SECOND}]

    def respond(req):
        if req.url.path.endswith("cve.json"):
            assert req.url.params["page"] == "1"
            return httpx.Response(200, json=rows)
        return httpx.Response(200, json={"name": FIRST})

    connector = builtin.RedHatConnector()
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        monkeypatch.setattr(recent, "WINDOW", 1)
        initial = await connector.fetch(client, {"cve_ids": []}, {})
        assert [r.cve_id for r in initial.records] == [FIRST]
        rows[0]["severity"] = "critical"
        result = await connector.fetch(client, {}, initial.checkpoint)
        assert len(result.records) == 1
        assert result.checkpoint != initial.checkpoint
        rows.pop()
        monkeypatch.setattr(recent, "WINDOW", 2)
        assert await recent.changes(client, recent.redhat) == result.checkpoint["seen"]


async def test_delayed_records_and_invalid_ids(monkeypatch):
    connector = builtin.OSVConnector()
    monkeypatch.setattr(recent, "changes", AsyncMock(return_value={FIRST: "a", SECOND: "b"}))
    missing = builtin.ConnectorError("not ready", 404)
    valid = ({"id": SECOND}, 200, {})
    fetch = AsyncMock(
        side_effect=[
            missing,
            valid,
            ({"id": FIRST}, 200, {}),
            valid,
            missing,
            builtin.ConnectorError("limit", 429),
        ]
    )
    monkeypatch.setattr(builtin, "fetch_json", fetch)
    result = await connector.fetch(None, {}, {})
    assert result.checkpoint["retry"] == [FIRST]
    assert result.checkpoint["seen"] == {SECOND: "b"}
    result = await connector.fetch(None, {}, result.checkpoint)
    assert result.checkpoint["retry"] == []
    with pytest.raises(builtin.ConnectorError, match="mismatch"):
        await connector.fetch(None, {}, {})
    with pytest.raises(builtin.ConnectorError, match="not ready"):
        await connector.fetch(None, {"cve_ids": [FIRST]}, {})
    with pytest.raises(builtin.ConnectorError, match="limit"):
        await connector.fetch(None, {}, {})
