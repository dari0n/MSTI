from datetime import UTC, timedelta

from sqlalchemy import Date, case, cast, func, select
from sqlalchemy.orm import aliased

from app.connectors.builtin import parse_datetime
from app.core.errors import not_found
from app.models.base import utcnow
from app.models.intelligence import (
    CVERecord,
    Source,
    SourceFetchHistory,
    SourceItem,
    Vulnerability,
    VulnerabilitySnapshot,
    VulnerabilitySource,
    VulnerabilityTag,
)
from app.models.telegram import Publication
from app.services.collection_report import collection_report
from app.services.evidence import INACTIVE
from app.services.references import reference
from app.services.tags import normalize
from app.services.timeline import facts


async def heatmap(db, days, tags, minimum, maximum, unknown, cell=None):
    now = utcnow()
    start = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
    seen = Vulnerability.first_seen_at
    day = (
        cast(func.timezone("UTC", seen), Date)
        if db.get_bind().dialect.name == "postgresql"
        else func.date(seen)
    )
    score = CVERecord.cvss_score
    band = case(
        (score.is_(None), "none"),
        (score >= 9, "critical"),
        (score >= 7, "high"),
        (score >= 4, "medium"),
        (score > 0, "low"),
        else_="zero",
    )
    stmt = (
        select(day, band, func.count())
        .select_from(Vulnerability)
        .outerjoin(Vulnerability.cve)
        .where(
            seen.between(start, now),
            func.upper(func.coalesce(CVERecord.cve_status, "")).not_in(INACTIVE),
        )
    )
    allowed = score.between(minimum, maximum)
    stmt = stmt.where(allowed | score.is_(None) if unknown else allowed)
    for key in {normalize(t).casefold() for t in tags or []}:
        stmt = stmt.where(
            select(VulnerabilityTag.key)
            .where(
                VulnerabilityTag.key == key, VulnerabilityTag.vulnerability_id == Vulnerability.id
            )
            .exists()
        )
    sample = []
    if cell:
        target, category = cell.split("/")
        selected = next(
            (
                start + timedelta(days=i)
                for i in range(days)
                if (start.date() + timedelta(days=i)).isoformat() == target
            ),
            None,
        )
        if selected:
            sample = list(
                await db.scalars(
                    stmt.with_only_columns(Vulnerability.normalization_key)
                    .where(seen >= selected, seen < selected + timedelta(days=1), band == category)
                    .order_by(seen.desc(), Vulnerability.normalization_key)
                    .limit(30)
                )
            )
    rows = await db.execute(stmt.group_by(day, band))
    return {
        "sample": sample,
        "days": [(start.date() + timedelta(days=i)).isoformat() for i in range(days)],
        "cells": [{"day": str(d), "band": b, "count": n} for d, b, n in rows],
    }


async def quality(db, days):
    report = await collection_report(db, days * 24)
    h = SourceFetchHistory
    counts = await db.execute(
        select(
            h.source_id,
            func.sum(h.items_received),
            func.sum(h.items_created),
            func.sum(h.items_updated),
            func.avg(h.duration_ms),
        )
        .where(h.finished_at.between(report["since"], report["until"]), h.status == "SUCCEEDED")
        .group_by(h.source_id)
    )
    metrics = {
        str(k): dict(received=r, created=c, updated=u, duration_ms=round(ms))
        for k, r, c, u, ms in counts
    }
    names = {
        str(k): (v, url)
        for k, v, url in await db.execute(select(Source.id, Source.name, Source.base_url))
    }
    for source in report["sources"]:
        source["name"], source["base_url"] = names.get(source["id"], (source["type"], None))
        source.update(
            metrics.get(source["id"], dict(received=0, created=0, updated=0, duration_ms=None))
        )
    return report


async def lifecycle(db, vid, *, publications=False):
    record = await db.get(Vulnerability, vid)
    if not record:
        raise not_found("Vulnerability")
    events = []

    def add(when, label, source, *, external=False, day=False, url=None, links=None):
        if when:
            at = when.astimezone(UTC) if when.tzinfo else when.replace(tzinfo=UTC)
            events.append(
                dict(
                    at=at,
                    label=label,
                    source=source,
                    scope="source" if external else "internal",
                    day=at.date().isoformat() if day else None,
                    link=reference(url, source),
                    links=links or [],
                )
            )

    add(record.first_seen_at, "Карточка импортирована в MSTI", "MSTI")
    rows = await db.execute(
        select(Source.type, SourceItem, VulnerabilitySource.created_at)
        .select_from(VulnerabilitySource)
        .join(SourceItem, SourceItem.id == VulnerabilitySource.source_item_id)
        .join(Source, Source.id == SourceItem.source_id)
        .where(VulnerabilitySource.vulnerability_id == vid)
        .order_by(VulnerabilitySource.created_at)
    )
    citations = {}
    for index, (kind, item, linked) in enumerate(rows):
        published, modified = item.source_published_at, item.source_modified_at
        url = item.canonical_url
        citations[item.id] = url
        raw = item.raw_payload
        if index:
            add(linked, "Подключены данные источника", kind, url=url)
        if modified and modified != published:
            add(modified, "Последнее обновление источника", kind, external=True, url=url)
        if kind == "CISA_KEV":
            add(published, "Добавлено в CISA KEV", kind, external=True, day=True, url=url)
            add(
                parse_datetime(raw.get("dueDate")),
                "Срок выполнения требований CISA",
                kind,
                external=True,
                day=True,
                url=url,
            )
            continue
        links = []
        if kind == "NVD_CVE":
            for ref in raw.get("references", []):
                tags = ref.get("tags") or []
                if "Vendor Advisory" in tags or "Patch" in tags:
                    name = "Исправление" if "Patch" in tags else "Бюллетень поставщика"
                    link = reference(ref.get("url"), name)
                    if link and link not in links:
                        links.append(link)
        label = {"NVD_CVE": "Опубликовано в NVD", "CVE_ORG": "Публикация CVE"}.get(
            kind, "Публикация источника"
        )
        add(published, label, kind, external=True, url=url, links=links)
    if publications:
        for sent in await db.scalars(
            select(Publication.sent_at).where(
                Publication.status == "SENT",
                Publication.payload["vulnerability_id"].as_string() == str(vid),
            )
        ):
            add(sent, "Отправлено в Telegram", "MSTI")
    by_item = {}
    for snap in await db.scalars(
        select(VulnerabilitySnapshot)
        .where(VulnerabilitySnapshot.vulnerability_id == vid)
        .order_by(VulnerabilitySnapshot.created_at, VulnerabilitySnapshot.revision)
    ):
        data, _ = facts(snap)
        kind = snap.snapshot_json.get("source_type") or "MSTI"
        # Compare revisions of a single advisory, never different scoring authorities.
        state = by_item.setdefault(snap.source_item_id, {})
        url = citations.get(snap.source_item_id)
        statement = snap.snapshot_json.get("statement", {})
        status = statement.get("status")
        if (
            status
            and status != state.get("status")
            and (state.get("status") or status.upper() in INACTIVE)
        ):
            add(snap.created_at, f"Получен статус · {status}", kind, url=url)
        state["status"] = status
        score = data.get("score")
        if score is not None:
            old = state.get("score")
            if old is None:
                add(snap.created_at, f"Впервые получена оценка CVSS · {score}", kind, url=url)
            elif old != score:
                add(snap.created_at, f"Изменилась оценка CVSS · {old} → {score}", kind, url=url)
            state["score"] = score
        for field, label in (
            ("patches", "Обновлены сведения об исправлениях"),
            ("versions", "Изменены затронутые версии"),
        ):
            if field not in data:
                continue
            values = set(data[field])
            if field == "patches" and values and "had_patch" not in state:
                state["had_patch"] = True
                add(snap.created_at, "Впервые получены сведения об исправлении", kind, url=url)
            elif field in state and state[field] != values:
                add(snap.created_at, label, kind, url=url)
            state[field] = values
    ordered = []
    seen = set()
    for event in sorted(events, key=lambda e: e["at"]):
        identity = (event["at"], event["source"], event["label"], (event["link"] or {}).get("url"))
        if identity in seen:
            continue
        seen.add(identity)
        ordered.append(event)
    # A catalogue date and a local receipt timestamp have no meaningful interval.
    for event in ordered:
        event["gap_seconds"] = None
    return ordered


async def possible_duplicates(db, ids):
    # Shared URLs are evidence for review only. Multiple sources on one CVE are normal.
    if not ids:
        return {}
    link = VulnerabilitySource
    other = aliased(link)
    item = aliased(SourceItem)
    matches = await db.execute(
        select(link.vulnerability_id, Vulnerability.normalization_key)
        .select_from(link)
        .join(SourceItem, link.source_item_id == SourceItem.id)
        .join(item, item.canonical_url == SourceItem.canonical_url)
        .join(other, other.source_item_id == item.id)
        .join(Vulnerability, Vulnerability.id == other.vulnerability_id)
        .where(
            link.vulnerability_id.in_(ids),
            other.vulnerability_id != link.vulnerability_id,
            SourceItem.canonical_url.startswith("https://"),
            SourceItem.canonical_url.like("https://%/_%"),
        )
        .distinct()
        .order_by(Vulnerability.normalization_key)
    )
    grouped = {}
    for vid, key in matches:
        bucket = grouped.setdefault(vid, [])
        if len(bucket) < 5:
            bucket.append(key)
    return grouped


async def availability(db, days):
    from app.services.freshness import freshness

    now = utcnow()
    start = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
    dates = [(start.date() + timedelta(days=i)).isoformat() for i in range(days)]
    h = SourceFetchHistory
    day = (
        cast(func.timezone("UTC", h.finished_at), Date)
        if db.get_bind().dialect.name == "postgresql"
        else func.date(h.finished_at)
    )
    rows = await db.execute(
        select(h.source_id, day, h.status, func.count())
        .where(h.finished_at.between(start, now), h.status.in_(["SUCCEEDED", "FAILED"]))
        .group_by(h.source_id, day, h.status)
    )
    counts = {(sid, str(d), status): n for sid, d, status, n in rows}
    sources = []
    for src in await db.scalars(select(Source).order_by(Source.name)):
        health = src.health
        success = health.last_success_at if health else None
        state = freshness(src.enabled, success, src.poll_interval_seconds, now)
        if src.enabled and health:
            if health.status == "ERROR":
                state = "ERROR"
            elif health.status == "RUNNING":
                started = health.last_started_at
                if started and not started.tzinfo:
                    started = started.replace(tzinfo=UTC)
                state = (
                    "STALE"
                    if started and now - started > timedelta(seconds=2 * src.poll_interval_seconds)
                    else "RUNNING"
                )
        sources.append(
            {
                "id": str(src.id),
                "name": src.name,
                "base_url": src.base_url,
                "state": state,
                "last_success": success,
                "failures": health.consecutive_failures if health else 0,
                "next_run": health.next_run_at if health and src.enabled else None,
                "daily": [
                    [counts.get((src.id, d, k), 0) for k in ("SUCCEEDED", "FAILED")] for d in dates
                ],
            }
        )
    return {"days": dates, "as_of": now, "sources": sources}
