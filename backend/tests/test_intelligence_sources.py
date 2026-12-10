import json
import os
from pathlib import Path

import httpx
import pytest

from app.connectors.builtin import CVEOrgConnector, GitHubAdvisoriesConnector

FIXTURES = Path(__file__).parent / "fixtures"
LIVE_ENABLED = os.getenv("MAILSEC_LIVE_SOURCE_TESTS") == "1"
live = pytest.mark.live


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_cve_org_fixture_extracts_cna_metrics_cwe_and_affected_products():
    record = CVEOrgConnector().normalize(fixture("cve_org_3094.json"))

    assert record.cve_id == "CVE-2024-3094"
    assert record.cve_status == "PUBLISHED"
    assert record.cvss_score == 10.0
    assert record.cvss_version == "3.1"
    assert record.cvss_source == "CVE.org:redhat"
    assert record.cwe_ids == ["CWE-506"]
    assert record.products[0]["product"] == "xz"
    assert record.products[0]["conditions"]["versions"][1]["version"] == "5.6.1"
    assert record.products[1]["cpe23"] == ""
    assert record.products[1]["conditions"]["cpes"] == ["cpe:/o:redhat:enterprise_linux:9"]


def test_cve_org_rejected_record_uses_rejection_reason_without_inventing_metrics():
    value = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2",
        "cveMetadata": {"cveId": "CVE-2026-12345", "state": "REJECTED"},
        "containers": {
            "cna": {
                "rejectedReasons": [
                    {"lang": "en", "description": "Rejected as a duplicate assignment."}
                ]
            }
        },
    }

    record = CVEOrgConnector().normalize(value)

    assert record.cve_status == "REJECTED"
    assert record.summary == "Rejected as a duplicate assignment."
    assert record.cvss_score is None


def test_github_fixture_extracts_cvss_cwe_package_range_and_patch():
    record = GitHubAdvisoriesConnector().normalize(fixture("github_advisory.json"))

    assert record.external_id == "GHSA-ABCD-1234-EFGH"
    assert record.cve_id == "CVE-2050-00000"
    assert record.cvss_score == 7.6
    assert record.cvss_version == "3.1"
    assert record.cwe_ids == ["CWE-400"]
    assert record.products[0]["vendor"] == "npm"
    assert record.products[0]["product"] == "a-package"
    assert record.products[0]["patch_status"] == "PATCH_AVAILABLE"
    assert record.products[0]["conditions"]["vulnerable_version_range"] == "<=1.0.2"


def test_github_advisory_without_cve_retains_ghsa_identity():
    value = fixture("github_advisory.json")
    value["cve_id"] = None

    record = GitHubAdvisoriesConnector().normalize(value)

    assert record.cve_id is None
    assert record.external_id == "GHSA-ABCD-1234-EFGH"


async def test_github_fetch_persists_cursor_and_advances_after_final_page():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(
                200,
                json=[fixture("github_advisory.json")],
                headers={"Link": '<https://api.github.com/advisories?after=cursor-2>; rel="next"'},
            )
        return httpx.Response(200, json=[])

    connector = GitHubAdvisoriesConnector()
    config = {"results_per_page": 1, "max_pages": 1, "lookback_days": 7}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        first = await connector.fetch(client, config, {})
        second = await connector.fetch(client, config, first.checkpoint)

    assert len(first.records) == 1
    assert first.checkpoint["next_cursor"] == "cursor-2"
    assert second.records == []
    assert "next_cursor" not in second.checkpoint
    assert requests[0].url.params["modified"].startswith(">=")
    assert requests[1].url.params["after"] == "cursor-2"


async def test_github_targeted_fetch_uses_bearer_token_without_modified_filter():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-github-token"
        assert request.headers["X-GitHub-Api-Version"] == "2026-03-10"
        assert request.url.params["cve_id"] == "CVE-2050-00000"
        assert "modified" not in request.url.params
        return httpx.Response(200, json=[fixture("github_advisory.json")])

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await GitHubAdvisoriesConnector().fetch(
            client,
            {"token": "test-github-token", "cve_id": "CVE-2050-00000", "max_pages": 1},
            {},
        )

    assert len(result.records) == 1
    assert result.checkpoint == {}


def test_github_rejects_external_pagination_target():
    with pytest.raises(Exception, match="outside the official endpoint"):
        GitHubAdvisoriesConnector.parse_next_cursor(
            '<https://example.com/advisories?after=secret>; rel="next"'
        )


@live
@pytest.mark.skipif(not LIVE_ENABLED, reason="Set MAILSEC_LIVE_SOURCE_TESTS=1 for live smoke tests")
async def test_live_cve_org_public_record():
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as client:
        result = await CVEOrgConnector().fetch(client, {"cve_ids": ["CVE-2024-3094"]}, {})

    assert result.status == 200
    assert len(result.records) == 1
    assert result.records[0].cve_id == "CVE-2024-3094"
    assert result.records[0].summary


@live
@pytest.mark.skipif(not LIVE_ENABLED, reason="Set MAILSEC_LIVE_SOURCE_TESTS=1 for live smoke tests")
async def test_live_github_global_advisory():
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as client:
        result = await GitHubAdvisoriesConnector().fetch(
            client,
            {
                "cve_id": "CVE-2024-3094",
                "advisory_type": "unreviewed",
                "results_per_page": 5,
                "max_pages": 1,
            },
            {},
        )

    assert result.status == 200
    assert any(record.cve_id == "CVE-2024-3094" for record in result.records)
    assert any(record.external_id == "GHSA-RXWQ-X6H5-X525" for record in result.records)
