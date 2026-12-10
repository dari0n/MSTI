import asyncio
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@dataclass
class NormalizedRecord:
    external_id: str
    cve_id: str | None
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


@dataclass
class FetchResult:
    records: list[NormalizedRecord]
    status: int
    headers: dict = field(default_factory=dict)
    checkpoint: dict | None = None


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except ValueError:
        return None


def config_int(config: dict, key: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(config.get(key, default))
    except (TypeError, ValueError) as exc:
        raise ConnectorError(f"{key} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ConnectorError(f"{key} must be between {minimum} and {maximum}")
    return value


def config_cve_ids(config: dict) -> list[str]:
    ids = config.get("cve_ids", ["CVE-2024-3094"])
    if not isinstance(ids, list) or not 1 <= len(ids) <= 50:
        raise ConnectorError("cve_ids must contain between 1 and 50 identifiers")
    normalized = [str(value).upper().strip() for value in ids]
    if any(not CVE_ID_PATTERN.fullmatch(value) for value in normalized):
        raise ConnectorError("cve_ids contains an invalid CVE identifier")
    return list(dict.fromkeys(normalized))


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
    params: dict | None = None,
) -> tuple[Any, int, dict]:
    last_error = "Request failed"
    for attempt in range(3):
        try:
            response = await client.request(method, url, json=json, headers=headers, params=params)
            if response.status_code == 429 or response.status_code >= 500:
                last_error = f"Upstream HTTP {response.status_code}"
                if attempt < 2:
                    try:
                        retry_after = min(float(response.headers.get("retry-after", 0)), 30.0)
                    except ValueError:
                        retry_after = 0
                    await asyncio.sleep(max(retry_after, 0.5 * (2**attempt)))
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
            await asyncio.sleep(0.5 * (2**attempt))
    raise ConnectorError(last_error)


class CISAConnector:
    endpoint = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    async def fetch(self, client, config, checkpoint):
        payload, status, headers = await fetch_json(client, self.endpoint)
        vulnerabilities = payload.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise ConnectorError("CISA response has no vulnerabilities list", status)
        return FetchResult([self.normalize(item) for item in vulnerabilities], status, headers)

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
        limit = config_int(config, "results_per_page", 20, 1, 100)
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
        return FetchResult(
            [self.normalize(value["cve"]) for value in values], status, response_headers
        )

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
        ids = config_cve_ids(config)
        records = []
        status = 200
        headers = {}
        for cve_id in ids:
            payload, status, headers = await fetch_json(client, f"{self.endpoint}/{cve_id}")
            records.append(self.normalize(payload, cve_id))
        return FetchResult(records, status, headers)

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


class CVEOrgConnector:
    """Public CVE Services single-record API; bulk listing requires Bulk Download credentials."""

    endpoint = "https://cveawg.mitre.org/api/cve"

    async def fetch(self, client, config, checkpoint):
        records = []
        status = 200
        headers = {}
        for cve_id in config_cve_ids(config):
            payload, status, headers = await fetch_json(client, f"{self.endpoint}/{cve_id}")
            records.append(self.normalize(payload, expected_cve_id=cve_id))
        return FetchResult(records, status, headers)

    def normalize(self, value, expected_cve_id: str | None = None):
        if not isinstance(value, dict) or value.get("dataType") != "CVE_RECORD":
            raise ConnectorError("CVE.org response is not a CVE JSON 5 record")
        metadata = value.get("cveMetadata") or {}
        cve_id = str(metadata.get("cveId") or "").upper()
        if not CVE_ID_PATTERN.fullmatch(cve_id):
            raise ConnectorError("CVE.org record has no valid CVE identifier")
        if expected_cve_id and cve_id != expected_cve_id:
            raise ConnectorError("CVE.org record identifier does not match the request")
        containers = value.get("containers") or {}
        cna = containers.get("cna") or {}
        adp = containers.get("adp") or []
        descriptions = cna.get("descriptions") or cna.get("rejectedReasons") or []
        summary = next(
            (
                item.get("value") or item.get("description")
                for item in descriptions
                if item.get("lang") == "en"
            ),
            next(
                (
                    item.get("value") or item.get("description")
                    for item in descriptions
                    if item.get("value") or item.get("description")
                ),
                "",
            ),
        )
        metric = None
        metric_version = None
        metric_source = None
        for container in [cna, *adp]:
            for key, version in (
                ("cvssV4_0", "4.0"),
                ("cvssV3_1", "3.1"),
                ("cvssV3_0", "3.0"),
                ("cvssV2_0", "2.0"),
            ):
                metric = next(
                    (
                        item.get(key)
                        for item in container.get("metrics", [])
                        if isinstance(item.get(key), dict)
                    ),
                    None,
                )
                if metric:
                    metric_version = metric.get("version") or version
                    metric_source = (container.get("providerMetadata") or {}).get("shortName")
                    break
            if metric:
                break
        cwes = sorted(
            {
                description["cweId"].upper()
                for container in [cna, *adp]
                for problem in container.get("problemTypes", [])
                for description in problem.get("descriptions", [])
                if str(description.get("cweId", "")).upper().startswith("CWE-")
            }
        )
        products = []
        for container in [cna, *adp]:
            provider = (container.get("providerMetadata") or {}).get("shortName")
            for affected in container.get("affected", []):
                conditions = {
                    key: item
                    for key, item in affected.items()
                    if key not in {"vendor", "product", "cpes"}
                }
                if provider:
                    conditions["container_provider"] = provider
                cpes = affected.get("cpes") if isinstance(affected.get("cpes"), list) else []
                cpe23_values = [cpe for cpe in cpes if str(cpe).startswith("cpe:2.3:")]
                if cpes and not cpe23_values:
                    conditions["cpes"] = cpes
                for cpe23 in cpe23_values or [""]:
                    products.append(
                        {
                            "vendor": affected.get("vendor") or "",
                            "product": affected.get("product") or affected.get("packageName") or "",
                            "cpe23": cpe23,
                            "conditions": conditions,
                        }
                    )
        state = str(metadata.get("state") or "PUBLISHED").upper()
        title = cna.get("title") or f"{state.title()} CVE record"
        return NormalizedRecord(
            external_id=cve_id,
            cve_id=cve_id,
            title=f"{cve_id}: {title}"[:500],
            summary=summary,
            url=f"https://www.cve.org/CVERecord?id={cve_id}",
            published_at=parse_datetime(metadata.get("datePublished")),
            modified_at=parse_datetime(metadata.get("dateUpdated")),
            raw=value,
            cvss_score=metric.get("baseScore") if metric else None,
            cvss_version=metric_version,
            cvss_vector=metric.get("vectorString") if metric else None,
            cvss_source=f"CVE.org:{metric_source}" if metric_source else "CVE.org",
            cve_status=state,
            cwe_ids=cwes,
            products=products,
        )


class GitHubAdvisoriesConnector:
    endpoint = "https://api.github.com/advisories"
    api_version = "2026-03-10"

    async def fetch(self, client, config, checkpoint):
        per_page = config_int(config, "results_per_page", 20, 1, 100)
        max_pages = config_int(config, "max_pages", 3, 1, 10)
        lookback_days = config_int(config, "lookback_days", 7, 1, 90)
        advisory_type = str(config.get("advisory_type", "reviewed")).lower()
        if advisory_type not in {"reviewed", "unreviewed", "malware"}:
            raise ConnectorError("advisory_type must be reviewed, unreviewed or malware")
        cve_id = str(config.get("cve_id") or "").upper().strip()
        if cve_id and not CVE_ID_PATTERN.fullmatch(cve_id):
            raise ConnectorError("cve_id is not a valid CVE identifier")
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": self.api_version,
        }
        if config.get("token"):
            headers["Authorization"] = f"Bearer {config['token']}"
        checkpoint = checkpoint or {}
        started = datetime.now(timezone.utc)
        modified_since = str(
            checkpoint.get("modified_since") or (started - timedelta(days=lookback_days)).date()
        )
        try:
            date.fromisoformat(modified_since)
        except ValueError as exc:
            raise ConnectorError("GitHub checkpoint modified_since is invalid") from exc
        params = {
            "per_page": per_page,
            "sort": "updated",
            "direction": "asc",
            "type": advisory_type,
        }
        if cve_id:
            params["cve_id"] = cve_id
        else:
            params["modified"] = f">={modified_since}"
        if checkpoint.get("next_cursor") and not cve_id:
            params["after"] = checkpoint["next_cursor"]
        records = []
        status = 200
        response_headers = {}
        next_cursor = None
        latest_update = None
        for _ in range(max_pages):
            payload, status, response_headers = await fetch_json(
                client, self.endpoint, headers=headers, params=params
            )
            if not isinstance(payload, list):
                raise ConnectorError("GitHub advisories response is not a list", status)
            page_records = [self.normalize(item) for item in payload]
            records.extend(page_records)
            updates = [record.modified_at for record in page_records if record.modified_at]
            if updates:
                page_latest = max(updates)
                latest_update = max(latest_update or page_latest, page_latest)
            next_cursor = self.parse_next_cursor(response_headers.get("link"))
            if not next_cursor:
                break
            params["after"] = next_cursor
        if cve_id:
            new_checkpoint = {}
        elif next_cursor:
            new_checkpoint = {
                "modified_since": modified_since,
                "next_cursor": next_cursor,
            }
        else:
            new_checkpoint = {"modified_since": (latest_update or started).date().isoformat()}
        return FetchResult(records, status, response_headers, new_checkpoint)

    @staticmethod
    def parse_next_cursor(link_header: str | None) -> str | None:
        if not link_header:
            return None
        for part in link_header.split(","):
            sections = [section.strip() for section in part.split(";")]
            if len(sections) < 2 or 'rel="next"' not in sections[1:]:
                continue
            url = sections[0].strip()
            if not url.startswith("<") or not url.endswith(">"):
                raise ConnectorError("GitHub pagination Link is malformed")
            parsed = urlparse(url[1:-1])
            if (
                parsed.scheme != "https"
                or parsed.netloc != "api.github.com"
                or parsed.path != "/advisories"
            ):
                raise ConnectorError("GitHub pagination Link points outside the official endpoint")
            cursor = parse_qs(parsed.query).get("after", [None])[0]
            if not cursor:
                raise ConnectorError("GitHub pagination Link has no after cursor")
            return cursor
        return None

    def normalize(self, value):
        ghsa_id = str(value.get("ghsa_id") or "").lower()
        if not re.fullmatch(r"ghsa-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", ghsa_id):
            raise ConnectorError("GitHub advisory has no valid GHSA identifier")
        ghsa_id = ghsa_id.upper()
        cve_id = str(value.get("cve_id") or "").upper() or None
        if cve_id and not CVE_ID_PATTERN.fullmatch(cve_id):
            raise ConnectorError("GitHub advisory has an invalid CVE identifier")
        severities = value.get("cvss_severities") or {}
        metric = None
        version = None
        for key, candidate_version in (("cvss_v4", "4.0"), ("cvss_v3", None), ("cvss", None)):
            candidate = severities.get(key) if key != "cvss" else value.get("cvss")
            if candidate and candidate.get("vector_string") and candidate.get("score") is not None:
                metric = candidate
                vector = candidate["vector_string"]
                version = candidate_version or (
                    vector.split("/", 1)[0].split(":", 1)[1] if vector.startswith("CVSS:") else None
                )
                break
        products = []
        for vulnerability in value.get("vulnerabilities", []):
            package = vulnerability.get("package") or {}
            patched = vulnerability.get("first_patched_version")
            products.append(
                {
                    "vendor": package.get("ecosystem") or "",
                    "product": package.get("name") or "",
                    "patch_status": "PATCH_AVAILABLE" if patched else "UNKNOWN",
                    "conditions": {
                        "vulnerable_version_range": vulnerability.get("vulnerable_version_range"),
                        "first_patched_version": patched,
                        "vulnerable_functions": vulnerability.get("vulnerable_functions") or [],
                    },
                }
            )
        summary = value.get("description") or value.get("summary") or ""
        title = value.get("summary") or ghsa_id
        return NormalizedRecord(
            external_id=ghsa_id,
            cve_id=cve_id,
            title=f"{ghsa_id}: {title}"[:500],
            summary=summary,
            url=value.get("html_url") or f"https://github.com/advisories/{ghsa_id}",
            published_at=parse_datetime(value.get("published_at")),
            modified_at=parse_datetime(value.get("updated_at")),
            raw=value,
            cvss_score=metric.get("score") if metric else None,
            cvss_version=version,
            cvss_vector=metric.get("vector_string") if metric else None,
            cvss_source="GitHub Advisory Database" if metric else None,
            cwe_ids=sorted(
                {
                    str(cwe["cwe_id"]).upper()
                    for cwe in value.get("cwes", [])
                    if str(cwe.get("cwe_id", "")).upper().startswith("CWE-")
                }
            ),
            products=products,
        )


CONNECTORS = {
    "CISA_KEV": CISAConnector(),
    "NVD_CVE": NVDConnector(),
    "OSV": OSVConnector(),
    "CVE_ORG": CVEOrgConnector(),
    "GITHUB_ADVISORIES": GitHubAdvisoriesConnector(),
}
