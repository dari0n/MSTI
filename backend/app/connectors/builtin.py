from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx


@dataclass
class NormalizedRecord:
    external_id: str
    cve_id: str
    title: str
    summary: str
    url: str | None
    published_at: datetime | None
    modified_at: datetime | None
    raw: dict
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    cvss_source: str | None = None
    cve_status: str | None = None
    cwe_ids: list[str] = field(default_factory=list)
    products: list[dict] = field(default_factory=list)


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except ValueError:
        return None


class ConnectorError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


async def fetch_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    method: str = "GET",
    json: Any = None,
    headers: dict | None = None,
) -> tuple[Any, int, dict]:
    last_error = "Request failed"
    for attempt in range(3):
        try:
            response = await client.request(method, url, json=json, headers=headers)
            if response.status_code == 429 or response.status_code >= 500:
                last_error = f"Upstream HTTP {response.status_code}"
                if attempt < 2:
                    import asyncio

                    await asyncio.sleep(0.5 * (2**attempt))
                    continue
            response.raise_for_status()
            if len(response.content) > 20_000_000:
                raise ConnectorError("Upstream response exceeds 20 MB", response.status_code)
            return response.json(), response.status_code, dict(response.headers)
        except (httpx.HTTPError, ValueError) as exc:
            last_error = f"{type(exc).__name__}: {str(exc)[:300]}"
            if attempt == 2:
                status = (
                    exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
                )
                raise ConnectorError(last_error, status) from exc
            import asyncio

            await asyncio.sleep(0.5 * (2**attempt))
    raise ConnectorError(last_error)


class CISAConnector:
    endpoint = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    async def fetch(self, client, config, checkpoint):
        payload, status, headers = await fetch_json(client, self.endpoint)
        vulnerabilities = payload.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise ConnectorError("CISA response has no vulnerabilities list", status)
        return [self.normalize(item) for item in vulnerabilities], status, headers

    def normalize(self, item):
        cve = item["cveID"].upper()
        return NormalizedRecord(
            external_id=cve,
            cve_id=cve,
            title=f"{cve}: {item.get('vulnerabilityName', 'Known exploited vulnerability')}",
            summary=item.get("shortDescription", ""),
            url=f"https://nvd.nist.gov/vuln/detail/{cve}",
            published_at=parse_datetime(item.get("dateAdded")),
            modified_at=None,
            raw=item,
            cve_status="KEV_LISTED",
            products=[
                {
                    "vendor": item.get("vendorProject", ""),
                    "product": item.get("product", ""),
                    "conditions": {
                        "required_action": item.get("requiredAction"),
                        "due_date": item.get("dueDate"),
                        "known_ransomware": item.get("knownRansomwareCampaignUse"),
                    },
                }
            ],
        )


class NVDConnector:
    endpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    async def fetch(self, client, config, checkpoint):
        from datetime import datetime, timedelta, timezone
        from urllib.parse import urlencode

        limit = min(max(int(config.get("results_per_page", 20)), 1), 100)
        headers = {"apiKey": config["api_key"]} if config.get("api_key") else None
        now = datetime.now(timezone.utc)
        query = urlencode(
            {
                "resultsPerPage": limit,
                "lastModStartDate": (now - timedelta(days=7))
                .isoformat(timespec="milliseconds")
                .replace("+00:00", "Z"),
                "lastModEndDate": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            }
        )
        payload, status, response_headers = await fetch_json(
            client, f"{self.endpoint}?{query}", headers=headers
        )
        values = payload.get("vulnerabilities")
        if not isinstance(values, list):
            raise ConnectorError("NVD response has no vulnerabilities list", status)
        return [self.normalize(value["cve"]) for value in values], status, response_headers

    def normalize(self, cve):
        cve_id = cve["id"].upper()
        description = next(
            (item["value"] for item in cve.get("descriptions", []) if item.get("lang") == "en"),
            cve.get("descriptions", [{}])[0].get("value", "") if cve.get("descriptions") else "",
        )
        metric = None
        metric_version = None
        for key, version in (
            ("cvssMetricV40", "4.0"),
            ("cvssMetricV31", "3.1"),
            ("cvssMetricV30", "3.0"),
            ("cvssMetricV2", "2.0"),
        ):
            if cve.get("metrics", {}).get(key):
                metric = cve["metrics"][key][0]
                metric_version = version
                break
        data = metric.get("cvssData", {}) if metric else {}
        cwes = sorted(
            {
                description["value"]
                for weakness in cve.get("weaknesses", [])
                for description in weakness.get("description", [])
                if description.get("value", "").startswith("CWE-")
            }
        )
        products = []
        for configuration in cve.get("configurations", []):
            for node in configuration.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    products.append(
                        {
                            "vendor": "",
                            "product": "",
                            "cpe23": match.get("criteria"),
                            "conditions": {
                                key: value for key, value in match.items() if key != "criteria"
                            },
                        }
                    )
        return NormalizedRecord(
            external_id=cve_id,
            cve_id=cve_id,
            title=f"{cve_id}: {description[:180]}",
            summary=description,
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            published_at=parse_datetime(cve.get("published")),
            modified_at=parse_datetime(cve.get("lastModified")),
            raw=cve,
            cvss_score=data.get("baseScore"),
            cvss_version=data.get("version") or metric_version,
            cvss_vector=data.get("vectorString"),
            cvss_source=metric.get("source") if metric else None,
            cve_status=cve.get("vulnStatus"),
            cwe_ids=cwes,
            products=products,
        )


class OSVConnector:
    endpoint = "https://api.osv.dev/v1/vulns"

    async def fetch(self, client, config, checkpoint):
        ids = config.get("cve_ids", ["CVE-2024-3094"])
        if not isinstance(ids, list) or len(ids) > 50:
            raise ConnectorError("OSV cve_ids must be a list of at most 50 identifiers")
        records = []
        status = 200
        for value in ids:
            cve_id = str(value).upper()
            payload, status, headers = await fetch_json(client, f"{self.endpoint}/{cve_id}")
            records.append(self.normalize(payload, cve_id))
        return records, status, {}

    def normalize(self, value, cve_id):
        affected = []
        for entry in value.get("affected", []):
            package = entry.get("package", {})
            affected.append(
                {
                    "vendor": package.get("ecosystem", ""),
                    "product": package.get("name", ""),
                    "conditions": {
                        "ranges": entry.get("ranges", []),
                        "versions": entry.get("versions", []),
                    },
                }
            )
        severity = next(
            (item for item in value.get("severity", []) if item.get("type") == "CVSS_V3"), None
        )
        aliases = [alias.upper() for alias in value.get("aliases", []) if alias.startswith("CVE-")]
        canonical_cve = (
            cve_id
            if cve_id.startswith("CVE-")
            else (aliases[0] if aliases else value["id"].upper())
        )
        return NormalizedRecord(
            external_id=value["id"],
            cve_id=canonical_cve,
            title=f"{canonical_cve}: {value.get('summary', value['id'])}",
            summary=value.get("details") or value.get("summary", ""),
            url=f"https://osv.dev/vulnerability/{value['id']}",
            published_at=parse_datetime(value.get("published")),
            modified_at=parse_datetime(value.get("modified")),
            raw=value,
            cvss_vector=severity.get("score") if severity else None,
            cvss_version="3.x" if severity else None,
            cve_status=value.get("withdrawn") and "WITHDRAWN" or "PUBLISHED",
            products=affected,
        )


CONNECTORS = {"CISA_KEV": CISAConnector(), "NVD_CVE": NVDConnector(), "OSV": OSVConnector()}
