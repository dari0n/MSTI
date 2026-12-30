"""Fill missing NVD citations for public CVEs, without replaying notifications."""

from sqlalchemy import select

from app.connectors.builtin import CONNECTORS, CVE_ID_PATTERN, ConnectorError, fetch_json
from app.core.logging import get_logger
from app.models.intelligence import CVERecord, Source, SourceItem, VulnerabilitySource

logger = get_logger(__name__)
PUBLIC = ("CISA_KEV", "GITHUB_ADVISORIES", "CVE_ORG", "RED_HAT_CVE", "OSV")


async def missing(db, source_id, before="", limit=50):
    existing = (
        select(SourceItem.id)
        .where(SourceItem.source_id == source_id, SourceItem.external_id == CVERecord.cve_id)
        .exists()
    )
    public = (
        select(VulnerabilitySource.id)
        .join(SourceItem, SourceItem.id == VulnerabilitySource.source_item_id)
        .join(Source, Source.id == SourceItem.source_id)
        .where(
            VulnerabilitySource.vulnerability_id == CVERecord.vulnerability_id,
            Source.type.in_(PUBLIC),
        )
        .exists()
    )
    query = select(CVERecord.cve_id).where(public, ~existing)
    if before:
        query = query.where(CVERecord.cve_id < before)
    return list(await db.scalars(query.order_by(CVERecord.cve_id.desc()).limit(limit)))


async def lookup(client, config, ids):
    wanted = {i for i in ids if CVE_ID_PATTERN.fullmatch(i)}
    if not wanted:
        return []
    connector = CONNECTORS["NVD_CVE"]
    payload, _, _ = await fetch_json(
        client,
        connector.endpoint,
        params={"cveIds": ",".join(sorted(wanted))},
        headers={"apiKey": config["api_key"]} if config.get("api_key") else None,
    )
    return [
        connector.normalize(row["cve"])
        for row in payload["vulnerabilities"]
        if row["cve"]["id"] in wanted
    ]


async def attach(db, source, record):
    from app.services.intelligence import ingest_record

    # The live feed wins if it arrived while the archive request was in flight.
    if await db.scalar(
        select(SourceItem.id).where(
            SourceItem.source_id == source.id, SourceItem.external_id == record.cve_id
        )
    ) or not await db.scalar(select(CVERecord.id).where(CVERecord.cve_id == record.cve_id)):
        return False
    await ingest_record(db, source, record, notify=False)
    return True


async def supplement(db, source, client, config, result):
    # Always preserve the incremental feed's cursor. Avoid extra traffic during pagination.
    previous = source.health.checkpoint or {}
    state = result.checkpoint
    before = previous.get("archive_before", "")
    if state.get("next_cursor"):
        state["archive_before"] = before
        return []
    ids = await missing(db, source.id, before)
    state["archive_before"] = ids[-1] if len(ids) == 50 else ""
    if not ids:
        return []
    try:
        return await lookup(client, config, ids)
    except (ConnectorError, ValueError, TypeError, KeyError, AttributeError):
        logger.warning("nvd.archive.lookup_failed", count=len(ids))
        return []


async def context_series(db, vid, settings, provider):
    from datetime import date

    from app.connectors.builtin import parse_datetime
    from app.core.errors import AppError
    from app.services.intelligence import source_config
    from app.services.source_transport import source_client

    # Never forward private STIX identifiers or free-form queries to FIRST.
    pair = (
        await db.execute(
            select(CVERecord.cve_id, Source)
            .join(
                VulnerabilitySource,
                VulnerabilitySource.vulnerability_id == CVERecord.vulnerability_id,
            )
            .join(SourceItem, SourceItem.id == VulnerabilitySource.source_item_id)
            .join(Source, Source.id == SourceItem.source_id)
            .where(
                CVERecord.vulnerability_id == vid,
                Source.enabled.is_(True),
                Source.type.in_(("NVD_CVE", "CISA_KEV")),
            )
            .order_by(Source.type.desc())
        )
    ).first()
    if not pair:
        return []
    cve, source = pair
    try:
        async with source_client(settings, source.type, source_config(settings, source)) as client:
            if provider == "cve":
                connector = CONNECTORS["CVE_ORG"]
                raw, _, _ = await fetch_json(client, connector.endpoint + "/" + cve)
                item = connector.normalize(raw, expected_cve_id=cve)
                public = parse_datetime(raw["containers"]["cna"].get("datePublic"))
                return [
                    {
                        "source": "CVE.org",
                        "scope": "source",
                        "at": at,
                        "label": label,
                        "link": {"url": item.url, "kind": "CVE.org"},
                    }
                    for at, label in (
                        (public, "Раскрытие по данным CNA"),
                        (item.published_at, "Публикация CVE"),
                    )
                    if at
                ]
            payload, _, _ = await fetch_json(
                client,
                "https://api.first.org/data/v1/epss",
                params={"cve": cve, "scope": "time-series"},
            )
        points = {}
        for row in payload["data"]:
            if row["cve"] != cve:
                continue
            for point in [*row.get("time-series", []), row]:
                score = float(point["epss"])
                if 0 <= score <= 1:
                    points[date.fromisoformat(point["date"])] = score
        return [{"date": k, "score": v} for k, v in sorted(points.items())[-31:]]
    except (ConnectorError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise AppError(
            503, "CONTEXT_UNAVAILABLE", "Нет связи", "Источник временно недоступен"
        ) from exc
