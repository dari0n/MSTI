from collections import defaultdict
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.api.deps import DB, CurrentAuth, require_permission
from app.connectors.stix import parse_bundle
from app.core import permissions
from app.core.errors import AppError, conflict, not_found
from app.models.base import utcnow
from app.models.intelligence import CVERecord, Source, SourceItem, VulnerabilitySource
from app.models.stix import StixBulletin
from app.services.audit import add_audit
from app.services.references import reference

router = APIRouter(prefix="/stix", tags=["STIX"])
Admin = Annotated[CurrentAuth, Depends(require_permission(permissions.SOURCE_WRITE))]
MAX_BYTES = 1024 * 1024


def utc(value: datetime):
    return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)


@router.post("/import")
async def import_bundle(request: Request, db: DB, context: Admin):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() not in {
        "application/json",
        "application/stix+json",
    }:
        raise AppError(415, "STIX_TYPE", "Expected JSON")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_BYTES:
            raise AppError(413, "STIX_LIMIT", "Максимальный размер файла 1 МиБ")
        raw.extend(chunk)
    entries = parse_bundle(bytes(raw))
    keys = sorted(e[0] for e in entries)
    rows = await db.scalars(
        select(StixBulletin)
        .where(StixBulletin.id.in_(keys))
        .order_by(StixBulletin.id)
        .with_for_update()
    )
    existing = {row.id: row for row in rows}
    result = dict(created=0, updated=0, ignored=0, revoked=0)
    for key, modified, revoked, data in entries:
        row = existing.get(key)
        if row is not None:
            last = utc(row.modified)
            if (
                modified == last
                and not revoked
                and not row.revoked
                and "references" in data
                and "references" not in row.data
                and row.data
                == {k: v for k, v in data.items() if k not in ("references", "has_onion")}
            ):
                row.data = data
                row.reviewed = False
                result["updated"] += 1
                continue
            if modified == last and (revoked != row.revoked or (not revoked and data != row.data)):
                raise conflict("STIX_CONFLICT", "Разное содержимое одной версии STIX")
            if modified <= last or row.revoked:
                result["ignored"] += 1
                continue
            result["updated"] += 1
        else:
            row = StixBulletin(id=key)
            db.add(row)
            result["created"] += 1
        row.modified = modified
        row.imported = utcnow()
        row.revoked = revoked
        row.reviewed = False
        row.data = {} if revoked else data
        result["revoked"] += int(revoked)
    try:
        await add_audit(
            db,
            actor_user_id=context.user.id,
            action="stix.import",
            target_type="stix",
            target_id="bundle",
            after=result,
        )
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise conflict("STIX_CONFLICT", "Параллельный импорт, повторите запрос") from exc
    return result


@router.get("/reports")
async def reports(
    db: DB,
    _: Admin,
    offset: Annotated[int, Query(ge=0)] = 0,
    pending: bool = True,
    scope: Literal["all", "onion", "no_cve"] = "all",
):
    query = select(StixBulletin).where(StixBulletin.revoked.is_(False))
    if scope == "onion":
        query = query.where(StixBulletin.data["has_onion"].as_boolean().is_(True))
    elif scope == "no_cve":
        query = query.where(StixBulletin.data["cves"][0].as_string().is_(None))
    if pending:
        query = query.where(StixBulletin.reviewed.is_(False))
    total = await db.scalar(select(func.count()).select_from(query.subquery()))
    rows = (
        await db.scalars(
            query.order_by(StixBulletin.imported.desc(), StixBulletin.id).offset(offset).limit(10)
        )
    ).all()
    ids = {key for row in rows for key in row.data["cves"]}
    evidence = defaultdict(set)
    citations = defaultdict(list)
    if ids:
        links = await db.execute(
            select(
                CVERecord.cve_id,
                Source.type,
                SourceItem.canonical_url,
                SourceItem.source_published_at,
            )
            .select_from(CVERecord)
            .join(
                VulnerabilitySource,
                VulnerabilitySource.vulnerability_id == CVERecord.vulnerability_id,
            )
            .join(SourceItem, SourceItem.id == VulnerabilitySource.source_item_id)
            .join(Source, Source.id == SourceItem.source_id)
            .where(CVERecord.cve_id.in_(ids))
            .distinct()
        )
        for key, kind, url, date in links:
            if link := reference(url, kind):
                citations[key].append(
                    dict(**link, cve=key, published_at=utc(date) if date else None)
                )
            evidence[key].add(kind)
    items = []
    for row in rows:
        matches = [
            {"id": key, "sources": sorted(evidence[key]), "kev": "CISA_KEV" in evidence[key]}
            for key in row.data["cves"]
        ]
        items.append(
            {
                **row.data,
                "id": row.id,
                "modified": utc(row.modified),
                "imported": utc(row.imported),
                "reviewed": row.reviewed,
                "matches": matches,
                "evidence": sorted(
                    [link for key in row.data["cves"] for link in citations[key]],
                    key=lambda r: (
                        r["published_at"] is None,
                        r["published_at"],
                        r["kind"],
                        r["url"],
                    ),
                ),
            }
        )
    return {"items": items, "total": total}


@router.post("/reports/{key}/review")
async def review(key: str, modified: datetime, db: DB, context: Admin):
    row = await db.get(StixBulletin, key, with_for_update=True)
    if row is None or row.revoked:
        raise not_found("STIX report")
    if not modified.tzinfo or utc(row.modified) != modified:
        raise conflict("STIX_CONFLICT", "Отчёт изменился, обновите список")
    if not row.reviewed:
        row.reviewed = True
        await add_audit(
            db,
            actor_user_id=context.user.id,
            action="stix.review",
            target_type="stix",
            target_id=key,
            after={"modified": modified.isoformat()},
        )
        await db.commit()
    return {"reviewed": True}
