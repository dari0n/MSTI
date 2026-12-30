"""Resolve current source statements independently of ingestion order."""

from datetime import UTC

from sqlalchemy import select

from app.connectors.builtin import CONNECTORS, ConnectorError
from app.models.intelligence import SourceItem, VulnerabilitySource
from app.models.intelligence import VulnerabilitySnapshot as Snap

INACTIVE = ("REJECTED", "WITHDRAWN", "DUPLICATE")


def inactive(status):
    return (status or "").upper() in INACTIVE


def statement(kind, record):
    status = record.cve_status
    if inactive(status) and "duplicate" in record.summary.lower():
        status = "DUPLICATE"
    scores = []

    def add(score, version, vector, author, role):
        if score is not None:
            scores.append(
                dict(
                    score=float(score),
                    version=version,
                    vector=vector,
                    author=author,
                    role=role,
                    source=kind,
                )
            )

    raw = record.raw
    if kind == "NVD_CVE":
        for key, rows in raw.get("metrics", {}).items():
            if key.startswith("cvssMetric"):
                for row in rows:
                    data = row.get("cvssData", {})
                    add(
                        data.get("baseScore"),
                        data.get("version")
                        or {
                            "cvssMetricV40": "4.0",
                            "cvssMetricV31": "3.1",
                            "cvssMetricV30": "3.0",
                            "cvssMetricV2": "2.0",
                        }.get(key),
                        data.get("vectorString"),
                        row.get("source"),
                        row.get("type"),
                    )
    if kind == "CVE_ORG":
        containers = raw.get("containers", {})
        for container in [containers.get("cna", {}), *containers.get("adp", [])]:
            author = (container.get("providerMetadata") or {}).get("shortName")
            for metric in container.get("metrics", []):
                for key, data in metric.items():
                    if key.startswith("cvss") and isinstance(data, dict):
                        add(
                            data.get("baseScore"),
                            data.get("version") or key[5:].replace("_", "."),
                            data.get("vectorString"),
                            f"CVE.org:{author}" if author else "CVE.org",
                            "CNA" if container is containers.get("cna") else "ADP",
                        )
    if kind == "GITHUB_ADVISORIES":
        variants = raw.get("cvss_severities") or {}
        for candidate in [variants.get("cvss_v4"), variants.get("cvss_v3"), raw.get("cvss")]:
            if candidate and candidate.get("vector_string") and candidate.get("score") is not None:
                vector = candidate["vector_string"]
                version = vector.partition("/")[0].removeprefix("CVSS:")
                add(candidate["score"], version, vector, "GitHub Advisory Database", None)
    if not scores:
        add(record.cvss_score, record.cvss_version, record.cvss_vector, record.cvss_source, None)
    return dict(
        kind=kind,
        status=status,
        scores=[s for i, s in enumerate(scores) if s not in scores[:i]],
        cwes=record.cwe_ids,
    )


def ranking(s):
    rank = {"NVD_CVE": 0, "CVE_ORG": 1, "RED_HAT_CVE": 3, "GITHUB_ADVISORIES": 4}.get(
        s["source"], 5
    )
    if s["role"] == "Secondary":
        rank = 2
    return (
        {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}.get(s["version"], 4),
        rank,
        s["role"] not in ("Primary", "CNA"),
        s["author"] or "",
        s["vector"] or "",
        s["score"],
    )


def resolve(rows):
    # Each row holds the latest statement and its original publication and update dates.
    active = [row for row in rows if not inactive(row[0]["status"])]
    veto = [r for r in rows if r[0]["kind"] in ("CVE_ORG", "NVD_CVE") and inactive(r[0]["status"])]

    def priority(row):
        return {"CVE_ORG": 0, "NVD_CVE": 1, "GITHUB_ADVISORIES": 2, "CISA_KEV": 4}.get(
            row[0]["kind"], 3
        )

    ordered = sorted(veto or active or rows, key=priority)
    status = next((s["status"] for s, _, _ in ordered if s["status"]), None)
    scores = sorted(
        [score for s, _, _ in active for score in s["scores"] if 0 <= score["score"] <= 10],
        key=ranking,
    )
    dates = sorted(active or rows, key=priority)
    published = next((p for s, p, _ in dates if p and s["kind"] != "CISA_KEV"), None)
    modified = max(
        (m for _, _, m in dates if m),
        default=None,
        key=lambda m: m.replace(tzinfo=UTC) if not m.tzinfo else m,
    )
    return dict(
        cve_status=status,
        published_at=published,
        last_modified_at=modified,
        cwe_ids=sorted({c for s, _, _ in active for c in s["cwes"]}),
    ), [] if veto else scores


def apply(cve, rows):
    fields, scores = resolve(rows)
    top = scores[0] if scores else {}
    for name, value in fields.items():
        setattr(cve, name, value)
    cve.cvss_score = top.get("score")
    cve.cvss_version = top.get("version")
    cve.cvss_vector = top.get("vector")
    cve.cvss_source = top.get("author")


def legacy(data):
    kind = data.get("source_type")
    try:
        args = [data["external_id"]] if kind == "OSV" else []
        record = CONNECTORS[kind].normalize(data["raw"], *args)
    except (KeyError, ValueError, TypeError, AttributeError, IndexError, ConnectorError):
        return dict(kind=kind, status=None, scores=[], cwes=[])
    return statement(kind, record)


async def current(db, vid, exclude=None):
    latest = (
        select(Snap.id)
        .where(Snap.source_item_id == SourceItem.id, Snap.vulnerability_id == vid)
        .order_by(Snap.revision.desc().nulls_last(), Snap.created_at.desc())
        .limit(1)
        .correlate(SourceItem)
        .scalar_subquery()
    )
    query = (
        select(Snap.snapshot_json, SourceItem.source_published_at, SourceItem.source_modified_at)
        .select_from(SourceItem)
        .join(VulnerabilitySource, VulnerabilitySource.source_item_id == SourceItem.id)
        .join(Snap, Snap.id == latest)
        .where(VulnerabilitySource.vulnerability_id == vid)
        .order_by(SourceItem.external_id)
    )
    if exclude:
        query = query.where(SourceItem.id != exclude)
    return [(data.get("statement") or legacy(data), p, m) for data, p, m in await db.execute(query)]
