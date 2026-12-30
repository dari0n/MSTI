from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.base import utcnow
from app.models.intelligence import CVERecord, Source, SourceFetchHistory, Vulnerability
from app.services.evidence import INACTIVE
from app.services.freshness import freshness


async def collection_report(db: AsyncSession, hours: int) -> dict:
    now = utcnow()
    since = now - timedelta(hours=hours)
    history = SourceFetchHistory
    counts = await db.execute(
        select(history.source_id, history.status, func.count())
        .where(history.finished_at.between(since, now))
        .group_by(history.source_id, history.status)
    )
    runs = {(sid, status): count for sid, status, count in counts}
    records = await db.execute(
        select(Vulnerability.record_type, func.count())
        .outerjoin(Vulnerability.cve)
        .where(
            Vulnerability.first_seen_at.between(since, now),
            func.upper(func.coalesce(CVERecord.cve_status, "")).not_in(INACTIVE),
        )
        .group_by(Vulnerability.record_type)
    )
    totals = dict(records.all())
    sources = []
    for source in await db.scalars(select(Source).order_by(Source.type)):
        health = source.health
        last = health.last_success_at if health else None
        sources.append(
            {
                "id": str(source.id),
                "type": source.type,
                "status": health.status if health else "NEVER_RUN",
                "last_success_at": last,
                "freshness": freshness(source.enabled, last, source.poll_interval_seconds, now),
                "succeeded": runs.get((source.id, "SUCCEEDED"), 0),
                "failed": runs.get((source.id, "FAILED"), 0),
            }
        )
    return {
        "since": since,
        "until": now,
        "new_cves": totals.get("CVE", 0),
        "new_advisories": totals.get("ADVISORY", 0),
        "sources": sources,
    }
