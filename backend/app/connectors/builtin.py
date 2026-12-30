import asyncio
import hashlib
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import getproxies_environment, proxy_bypass_environment

import feedparser
import httpx

from app.connectors import recent
from app.services.version_ranges import (
    cve_version_ranges,
    github_version_range,
    osv_version_ranges,
)

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CVE_ID_SEARCH_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
DEFAULT_RSS_URL = "https://security.access.redhat.com/data/meta/v1/rhsa.rss"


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
    ids = config.get("cve_ids")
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


def _request_error(exc: httpx.HTTPError | ValueError) -> ConnectorError:
    status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
    return ConnectorError(f"{type(exc).__name__}: {str(exc)[:300]}", status)


async def fetch_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    method: str = "GET",
    json: Any = None,
    headers: dict | None = None,
    params: dict | None = None,
) -> tuple[Any, int, dict]:
    for attempt in range(3):
        try:
            response = await client.request(method, url, json=json, headers=headers, params=params)
            if response.status_code == 429 or response.status_code >= 500:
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
            failure = exc
            if attempt < 2:
                await asyncio.sleep(0.5 * (2**attempt))
    raise _request_error(failure) from failure


async def fetch_text(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict | None = None,
    max_bytes: int = 5_000_000,
) -> tuple[str, int, dict]:
    for attempt in range(3):
        try:
            response = await client.get(url, headers=headers)
            if response.status_code == 429 or response.status_code >= 500:
                if attempt < 2:
                    try:
                        retry_after = min(float(response.headers.get("retry-after", 0)), 30.0)
                    except ValueError:
                        retry_after = 0
                    await asyncio.sleep(max(retry_after, 0.5 * (2**attempt)))
                    continue
            if response.status_code == 304:
                return "", 304, dict(response.headers)
            response.raise_for_status()
            if len(response.content) > max_bytes:
                raise ConnectorError(
                    f"Upstream response exceeds {max_bytes // 1_000_000} MB", response.status_code
                )
            return response.text, response.status_code, dict(response.headers)
        except httpx.HTTPError as exc:
            failure = exc
            if attempt < 2:
                await asyncio.sleep(0.5 * (2**attempt))
    raise _request_error(failure) from failure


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
            url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}",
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
        limit = config_int(config, "results_per_page", 100, 1, 100)
        headers = {"apiKey": config["api_key"]} if config.get("api_key") else None
        now = datetime.now(timezone.utc)
        # Paginate a frozen window. Overlap successive windows for delayed indexing.
        cursor = checkpoint.get("next_cursor") or 0
        start = checkpoint.get("window_start") or (now - timedelta(hours=1)).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z")
        end = checkpoint.get("window_end") or now.isoformat(timespec="milliseconds").replace(
            "+00:00", "Z"
        )
        query = urlencode(
            {
                "resultsPerPage": limit,
                "startIndex": cursor,
                "lastModStartDate": start,
                "lastModEndDate": end,
            }
        )
        payload, status, response_headers = await fetch_json(
            client, f"{self.endpoint}?{query}", headers=headers
        )
        values = payload.get("vulnerabilities")
        if not isinstance(values, list):
            raise ConnectorError("NVD response has no vulnerabilities list", status)
        offset = int(cursor) + len(values)
        if offset < int(payload.get("totalResults", offset)):
            if not values:
                raise ConnectorError("Empty NVD page before end of window", status)
            state = {"window_start": start, "window_end": end, "next_cursor": offset}
        else:
            watermark = parse_datetime(end) - timedelta(minutes=5)
            state = {
                "window_start": watermark.isoformat(timespec="milliseconds").replace("+00:00", "Z")
            }
        return FetchResult(
            [self.normalize(value["cve"]) for value in values], status, response_headers, state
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
                metric = min(
                    cve["metrics"][key],
                    key=lambda m: (
                        m.get("type") != "Primary",
                        m.get("source") or "",
                        m.get("cvssData", {}).get("vectorString") or "",
                    ),
                )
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
                    version_range = {
                        "version_scheme": "OPAQUE",
                        "status": "AFFECTED" if match.get("vulnerable", True) else "UNAFFECTED",
                        "start_including": match.get("versionStartIncluding"),
                        "start_excluding": match.get("versionStartExcluding"),
                        "end_including": match.get("versionEndIncluding"),
                        "end_excluding": match.get("versionEndExcluding"),
                    }
                    criteria = str(match.get("criteria") or "")
                    criteria_parts = criteria.split(":")
                    cpe_version = criteria_parts[5] if len(criteria_parts) > 5 else ""
                    if not any(
                        version_range[key]
                        for key in (
                            "start_including",
                            "start_excluding",
                            "end_including",
                            "end_excluding",
                        )
                    ):
                        version_range = {
                            "version_scheme": "OPAQUE",
                            "status": version_range["status"],
                            "exact_versions": [cpe_version]
                            if cpe_version not in {"", "*", "-"}
                            else [],
                            "all_versions": cpe_version == "*",
                        }
                    products.append(
                        {
                            "vendor": "",
                            "product": "",
                            "cpe23": match.get("criteria"),
                            "conditions": {
                                key: value for key, value in match.items() if key != "criteria"
                            },
                            "version_ranges": [version_range],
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


class RecentConnector:
    suffix = ""

    @staticmethod
    def validate_config(config):
        if config.get("cve_ids", []) != []:
            config_cve_ids(config)

    async def fetch(self, client, config, checkpoint):
        if config.get("cve_ids", []) != []:
            ids = config_cve_ids(config)
            state = None
        else:
            index = await recent.changes(client, self.index)
            previous = (checkpoint or {}).get("seen")
            # Bootstrap from the newest batch, then drain every observed change.
            if previous is None:
                previous = dict(list(index.items())[recent.BATCH :])
            seen = {k: v for k, v in index.items() if previous.get(k) == v}
            waiting = [key for key in index if key not in seen]
            # Put delayed upstream records behind fresh ones. Keep the retry queue
            # out of the rapid backlog loop when only missing records remain.
            retry = (checkpoint or {}).get("retry", [])
            fresh = [key for key in waiting if key not in retry]
            delayed = [key for key in retry if key in waiting]
            ids = (fresh + delayed)[: recent.BATCH]
            state = {
                "seen": seen,
                "next_cursor": len(fresh) > len(ids),
                "retry": [key for key in delayed if key not in ids],
            }

        records = []
        status = 200
        headers = {}
        for key in ids:
            try:
                payload, status, headers = await fetch_json(
                    client, f"{self.endpoint}/{key}{self.suffix}"
                )
                record = self.normalize(payload, key)
                if record.cve_id != key or record.external_id.upper() != key:
                    raise ConnectorError("CVE identifier mismatch")
            except ConnectorError as error:
                if state is None or error.status != 404:
                    raise
                state["retry"].append(key)
                continue
            records.append(record)
            if state is not None:
                state["seen"][key] = index[key]
        return FetchResult(records, status, headers, state)


class OSVConnector(RecentConnector):
    index = staticmethod(recent.osv)
    endpoint = "https://api.osv.dev/v1/vulns"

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
                    "version_ranges": osv_version_ranges(entry),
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


class CVEOrgConnector(RecentConnector):
    index = staticmethod(recent.cve)
    endpoint = "https://cveawg.mitre.org/api/cve"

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
                            "version_ranges": cve_version_ranges(affected),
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
                    "version_ranges": github_version_range(
                        vulnerability.get("vulnerable_version_range"),
                        package.get("ecosystem"),
                        patched,
                    ),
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
            cve_status="WITHDRAWN" if value.get("withdrawn_at") else None,
            cwe_ids=sorted(
                {
                    str(cwe["cwe_id"]).upper()
                    for cwe in value.get("cwes", [])
                    if str(cwe.get("cwe_id", "")).upper().startswith("CWE-")
                }
            ),
            products=products,
        )


class VendorCVEConnector(RecentConnector):
    suffix = ".json"

    def normalize(self, value, expected_cve_id: str | None = None):
        raise NotImplementedError


class RedHatConnector(VendorCVEConnector):
    index = staticmethod(recent.redhat)
    endpoint = "https://access.redhat.com/hydra/rest/securitydata/cve"
    vendor_name = "Red Hat"

    def normalize(self, value, expected_cve_id: str | None = None):
        if not isinstance(value, dict):
            raise ConnectorError("Red Hat response is not an object")
        cve_id = str(value.get("name") or "").upper()
        if not CVE_ID_PATTERN.fullmatch(cve_id):
            raise ConnectorError("Red Hat record has no valid CVE identifier")
        if expected_cve_id and cve_id != expected_cve_id:
            raise ConnectorError("Red Hat record identifier does not match the request")
        bugzilla = value.get("bugzilla") or {}
        details = value.get("details") or []
        if isinstance(details, str):
            details = [details]
        summary_parts = [str(item) for item in details if str(item).strip()]
        if not summary_parts and bugzilla.get("description"):
            summary_parts.append(str(bugzilla["description"]))
        if value.get("statement"):
            summary_parts.append(f"Red Hat statement: {value['statement']}")
        cvss = value.get("cvss3") or {}
        try:
            cvss_score = float(cvss["cvss3_base_score"])
        except (KeyError, TypeError, ValueError):
            cvss_score = None
        vector = cvss.get("cvss3_scoring_vector")
        version = (
            vector.split("/", 1)[0].split(":", 1)[1]
            if isinstance(vector, str) and vector.startswith("CVSS:")
            else None
        )
        products = []
        for release in value.get("affected_release") or []:
            conditions = {
                key: release[key]
                for key in ("advisory", "package", "release_date")
                if release.get(key) is not None
            }
            conditions["fix_state"] = "Fixed"
            cpe = str(release.get("cpe") or "")
            cpe23 = cpe if cpe.startswith("cpe:2.3:") else ""
            if cpe and not cpe23:
                conditions["cpe"] = cpe
            products.append(
                {
                    "vendor": self.vendor_name,
                    "product": release.get("product_name") or "",
                    "cpe23": cpe23,
                    "patch_status": "PATCH_AVAILABLE",
                    "conditions": conditions,
                    "version_ranges": [
                        {"version_scheme": "OPAQUE", "fixed": release.get("package")}
                    ],
                }
            )
        for state in value.get("package_state") or []:
            conditions = {
                key: state[key]
                for key in ("package_name", "fix_state")
                if state.get(key) is not None
            }
            cpe = str(state.get("cpe") or "")
            cpe23 = cpe if cpe.startswith("cpe:2.3:") else ""
            if cpe and not cpe23:
                conditions["cpe"] = cpe
            not_affected = str(state.get("fix_state") or "").lower() == "not affected"
            products.append(
                {
                    "vendor": self.vendor_name,
                    "product": state.get("product_name") or "",
                    "cpe23": cpe23,
                    "conditions": conditions,
                    "version_ranges": [
                        {
                            "version_scheme": "OPAQUE",
                            "status": "UNAFFECTED",
                            "all_versions": True,
                        }
                    ]
                    if not_affected
                    else [],
                }
            )
        title = bugzilla.get("description") or "Red Hat CVE record"
        return NormalizedRecord(
            external_id=cve_id,
            cve_id=cve_id,
            title=f"{cve_id}: {title}"[:500],
            summary="\n\n".join(summary_parts),
            url=f"https://access.redhat.com/security/cve/{cve_id}",
            published_at=parse_datetime(value.get("public_date")),
            modified_at=parse_datetime(value.get("last_modified")),
            raw=value,
            cvss_score=cvss_score,
            cvss_version=version,
            cvss_vector=vector,
            cvss_source=self.vendor_name if cvss_score is not None or vector else None,
            cve_status="PUBLISHED",
            cwe_ids=sorted(
                {
                    value.upper()
                    for value in re.findall(r"CWE-\d+", str(value.get("cwe") or ""), re.IGNORECASE)
                }
            ),
            products=products,
        )


class _PlainTextParser(HTMLParser):
    block_tags = {"br", "div", "li", "p", "tr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in self.block_tags:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.block_tags:
            self.parts.append("\n")

    def handle_data(self, data):
        self.parts.append(data)


def plain_text(value: Any) -> str:
    parser = _PlainTextParser()
    parser.feed(str(value or ""))
    parser.close()
    lines = [re.sub(r"\s+", " ", line).strip() for line in "".join(parser.parts).splitlines()]
    return "\n".join(line for line in lines if line)


def normalize_host(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ConnectorError("allowed_hosts contains an invalid host") from exc
    labels = host.split(".")
    if len(host) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    ):
        raise ConnectorError("allowed_hosts contains an invalid host")
    return host


def feed_settings(config: dict) -> tuple[str, str, int]:
    url = str(config.get("feed_url") or DEFAULT_RSS_URL).strip()
    parsed = urlparse(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConnectorError("feed_url has an invalid port") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or port not in {None, 443}
    ):
        raise ConnectorError("feed_url must be an HTTPS URL on port 443 without credentials")
    host = normalize_host(parsed.hostname)
    allowed = config.get("allowed_hosts", ["security.access.redhat.com"])
    if not isinstance(allowed, list) or not 1 <= len(allowed) <= 20:
        raise ConnectorError("allowed_hosts must contain between 1 and 20 hosts")
    allowed_hosts = {normalize_host(str(value)) for value in allowed}
    if host not in allowed_hosts:
        raise ConnectorError("feed_url host is not present in allowed_hosts")
    try:
        if not ipaddress.ip_address(host).is_global:
            raise ConnectorError("feed_url must resolve only to public IP addresses")
    except ValueError:
        pass
    return url, host, config_int(config, "max_entries", 50, 1, 200)


async def ensure_public_dns(host: str) -> None:
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    try:
        addresses = await asyncio.to_thread(socket.getaddrinfo, host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ConnectorError(f"Cannot resolve RSS/Atom host: {host}") from exc
    resolved = {item[4][0] for item in addresses}
    if not resolved or any(not ipaddress.ip_address(value).is_global for value in resolved):
        raise ConnectorError("RSS/Atom host resolves to a non-public IP address")


def feed_datetime(entry: dict, key: str) -> datetime | None:
    parsed = dict.get(entry, f"{key}_parsed")
    if parsed:
        return datetime(*parsed[:6], tzinfo=timezone.utc)
    return parse_datetime(dict.get(entry, key))


def feed_entry_id(entry: dict, title: str, link: str) -> str:
    explicit = str(entry.get("id") or entry.get("guid") or "").strip()
    if explicit:
        return explicit[:255]
    advisory = re.search(r"\b[A-Z]{2,12}-\d{4}:\d{4,}\b", f"{title} {link}")
    if advisory:
        return advisory.group(0)
    if link and len(link) <= 255:
        return link
    identity = explicit or link or title
    return f"feed:{hashlib.sha256(identity.encode()).hexdigest()}"


class RSSAtomConnector:
    endpoint = DEFAULT_RSS_URL

    @staticmethod
    def validate_config(config: dict) -> None:
        feed_settings(config)

    async def fetch(self, client, config, checkpoint):
        url, host, max_entries = feed_settings(config)
        checkpoint = checkpoint or {}
        headers = {
            "Accept": (
                "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8"
            )
        }
        if checkpoint.get("etag"):
            headers["If-None-Match"] = checkpoint["etag"]
        if checkpoint.get("last_modified"):
            headers["If-Modified-Since"] = checkpoint["last_modified"]
        content, status, response_headers = await self._download(
            client, url, host, headers, config.get("use_tor", False)
        )
        if status == 304:
            return FetchResult([], status, response_headers, checkpoint)
        records = self.parse(content, url, max_entries)
        new_checkpoint = {
            key: response_headers[key][:1000]
            for key in ("etag", "last-modified")
            if response_headers.get(key)
        }
        if "last-modified" in new_checkpoint:
            new_checkpoint["last_modified"] = new_checkpoint.pop("last-modified")
        return FetchResult(records, status, response_headers, new_checkpoint)

    @staticmethod
    async def _download(client, url, host, headers, tor):
        if tor:
            if url != DEFAULT_RSS_URL:
                raise ConnectorError("Custom feeds cannot use Tor")
            return await fetch_text(client, DEFAULT_RSS_URL, headers=headers)
        try:
            await ensure_public_dns(host)
        except ConnectorError as exc:
            # Only the built-in, immutable HTTPS endpoint may use proxy-side DNS.
            # A private DNS answer or a configurable feed must still fail closed.
            proxies = getproxies_environment()
            proxy = proxies.get("https")
            if (
                url != DEFAULT_RSS_URL
                or not isinstance(exc.__cause__, socket.gaierror)
                or not proxy
                or proxy_bypass_environment(host, proxies)
            ):
                raise
            async with httpx.AsyncClient(
                proxy=proxy, timeout=client.timeout, follow_redirects=False
            ) as proxied:
                return await fetch_text(proxied, DEFAULT_RSS_URL, headers=headers)
        return await fetch_text(client, url, headers=headers)

    def parse(self, content: str, feed_url: str = DEFAULT_RSS_URL, max_entries: int = 50):
        parsed = feedparser.parse(content)
        if parsed.bozo:
            raise ConnectorError(f"Malformed RSS/Atom feed: {str(parsed.bozo_exception)[:200]}")
        if not parsed.version:
            raise ConnectorError("Response is not a recognized RSS/Atom feed")
        records = []
        for entry in parsed.entries[:max_entries]:
            title = plain_text(entry.get("title")) or "Untitled advisory"
            link = str(entry.get("link") or "").strip()
            content = entry.get("content") or []
            content_value = (
                content[0].get("value", "")
                if isinstance(content, list) and content and isinstance(content[0], dict)
                else ""
            )
            summary = plain_text(entry.get("summary") or content_value)
            entry_id = feed_entry_id(entry, title, link)
            published_at = feed_datetime(entry, "published")
            modified_at = feed_datetime(entry, "updated")
            text = " ".join((title, summary, link))
            cve_ids = sorted({value.upper() for value in CVE_ID_SEARCH_PATTERN.findall(text)})
            raw = {
                "feed_url": feed_url,
                "entry_id": entry_id,
                "title": title,
                "link": link,
                "summary": summary,
                "published": dict.get(entry, "published"),
                "updated": dict.get(entry, "updated"),
                "cve_ids": cve_ids,
            }
            for cve_id in cve_ids or [None]:
                external_id = f"{entry_id}#{cve_id}" if cve_id else entry_id
                if len(external_id) > 255:
                    external_id = f"feed:{hashlib.sha256(external_id.encode()).hexdigest()}"
                records.append(
                    NormalizedRecord(
                        external_id=external_id,
                        cve_id=cve_id,
                        title=title[:500],
                        summary=summary,
                        url=link or None,
                        published_at=published_at,
                        modified_at=modified_at,
                        raw={**raw, "cve_id": cve_id},
                    )
                )
        return records


CONNECTORS = {
    "CISA_KEV": CISAConnector(),
    "NVD_CVE": NVDConnector(),
    "OSV": OSVConnector(),
    "CVE_ORG": CVEOrgConnector(),
    "GITHUB_ADVISORIES": GitHubAdvisoriesConnector(),
    "RSS_ATOM": RSSAtomConnector(),
    "RED_HAT_CVE": RedHatConnector(),
}
