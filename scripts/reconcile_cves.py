"""Recompute canonical CVE fields from stored public statements. No network or outbox writes."""

import argparse
import asyncio
from collections import Counter, defaultdict
from decimal import Decimal

from app.connectors.builtin import CONNECTORS
from app.core.config import Settings
from app.core.database import build_engine, build_sessionmaker
from app.models.intelligence import (
    CVERecord,
    Source,
    SourceItem,
    Vulnerability,
    VulnerabilitySource,
)
from app.services.enrichment import PUBLIC
from app.services.evidence import apply, statement
from sqlalchemy import select


async def reconcile(session, write):
    counts = Counter()
    after = ""
    while True:
        async with session() as db:
            cards = list(
                await db.scalars(
                    select(Vulnerability)
                    .join(Vulnerability.cve)
                    .where(CVERecord.cve_id > after)
                    .order_by(CVERecord.cve_id)
                    .limit(100)
                    .with_for_update(of=Vulnerability)
                )
            )
            if not cards:
                return counts
            after = cards[-1].cve.cve_id
            rows = defaultdict(list)
            query = (
                select(VulnerabilitySource.vulnerability_id, Source.type, SourceItem)
                .select_from(VulnerabilitySource)
                .join(SourceItem, SourceItem.id == VulnerabilitySource.source_item_id)
                .join(Source, Source.id == SourceItem.source_id)
                .where(VulnerabilitySource.vulnerability_id.in_([v.id for v in cards]))
                .order_by(SourceItem.external_id)
            )
            for vid, kind, item in await db.execute(query):
                if kind in (*PUBLIC, "NVD_CVE"):
                    args = [item.external_id] if kind == "OSV" else []
                    record = CONNECTORS[kind].normalize(item.raw_payload, *args)
                    rows[vid].append(
                        (
                            statement(kind, record),
                            item.source_published_at,
                            item.source_modified_at,
                        )
                    )
            for card in cards:
                if not rows[card.id]:
                    counts["skipped"] += 1
                    continue
                cve = card.cve
                previous = cve.cvss_score
                apply(cve, rows[card.id])
                if cve.cvss_score is not None:
                    cve.cvss_score = Decimal(str(cve.cvss_score))
                counts["checked"] += 1
                if db.is_modified(cve):
                    counts["changed"] += 1
                    card.version += 1
                    if previous != cve.cvss_score:
                        counts["score"] += 1
                        if ((previous or 0) >= 7) != ((cve.cvss_score or 0) >= 7):
                            counts["threshold"] += 1
            if write:
                await db.commit()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    engine = build_engine(Settings())
    try:
        print(dict(await reconcile(build_sessionmaker(engine), args.apply)))
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
