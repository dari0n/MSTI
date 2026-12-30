from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Query, Request, Response
from pydantic import AwareDatetime

from app.api.deps import DB, CurrentAuth, require_permission
from app.core import permissions
from app.core.config import Settings
from app.core.errors import AppError
from app.schemas.common import ActionRequest
from app.schemas.intelligence import (
    AffectedProductIdentityOut,
    SourceCreate,
    SourceFetchHistoryOut,
    SourceItemDetailOut,
    SourceItemOut,
    SourceOut,
    SourceUpdate,
    SyncResult,
    TagInput,
    TagOut,
    VulnerabilityDetailOut,
)
from app.services import statistics
from app.services import tags as tag_service
from app.services.bulk import Batch, apply_batch
from app.services.collection_report import collection_report
from app.services.favorites import set_favorite
from app.services.intelligence import (
    create_source,
    delete_source,
    get_source,
    get_source_item,
    get_vulnerability,
    list_affected_product_identities,
    list_source_history,
    list_source_items,
    list_sources,
    list_vulnerabilities,
    source_to_out,
    sync_source,
    update_source,
)
from app.services.intelligence_publications import post_options, send_post
from app.services.timeline import get_timeline

router = APIRouter(tags=["Intelligence"])
SourceRead = Annotated[CurrentAuth, Depends(require_permission(permissions.SOURCE_READ))]
SourceWrite = Annotated[CurrentAuth, Depends(require_permission(permissions.SOURCE_WRITE))]
SourceSync = Annotated[CurrentAuth, Depends(require_permission(permissions.SOURCE_SYNC))]
VulnerabilityRead = Annotated[
    CurrentAuth, Depends(require_permission(permissions.VULNERABILITY_READ))
]


def settings(request: Request) -> Settings:
    return request.app.state.settings


@router.get("/sources", response_model=list[SourceOut])
async def sources_list(request: Request, db: DB, _: SourceRead):
    return await list_sources(db, settings(request))


@router.post("/sources", response_model=SourceOut, status_code=201)
async def sources_create(payload: SourceCreate, request: Request, db: DB, context: SourceWrite):
    source = await create_source(db, settings(request), payload, context.user.id)
    return source_to_out(settings(request), source)


@router.get("/sources/{source_id}", response_model=SourceOut)
async def sources_get(source_id: UUID, request: Request, db: DB, _: SourceRead, response: Response):
    source = await get_source(db, source_id)
    response.headers["ETag"] = f'"{source.version}"'
    return source_to_out(settings(request), source)


@router.get("/sources/{source_id}/history")
async def source_history_list(
    source_id: UUID,
    db: DB,
    _: SourceRead,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    status: Literal["RUNNING", "SUCCEEDED", "FAILED"] | None = Query(default=None),
):
    items, total = await list_source_history(db, source_id, limit, offset, status)
    return {
        "items": [
            SourceFetchHistoryOut.model_validate(item, from_attributes=True) for item in items
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/sources/{source_id}/items")
async def source_items_list(
    source_id: UUID,
    db: DB,
    _: SourceRead,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None, max_length=200),
):
    items, total = await list_source_items(db, source_id, limit, offset, q)
    return {
        "items": [SourceItemOut.model_validate(item) for item in items],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/sources/{source_id}/items/{item_id}", response_model=SourceItemDetailOut)
async def source_items_get(source_id: UUID, item_id: UUID, db: DB, _: SourceRead):
    return await get_source_item(db, source_id, item_id)


@router.patch("/sources/{source_id}", response_model=SourceOut)
async def sources_update(
    source_id: UUID, payload: SourceUpdate, request: Request, db: DB, context: SourceWrite
):
    source = await update_source(db, settings(request), source_id, payload, context.user.id)
    return source_to_out(settings(request), source)


@router.delete("/sources/{source_id}", status_code=204)
async def sources_delete(source_id: UUID, payload: ActionRequest, db: DB, context: SourceWrite):
    await delete_source(db, source_id, context.user.id, payload.reason)
    return Response(status_code=204)


@router.post("/sources/{source_id}/sync", response_model=SyncResult)
async def sources_sync(source_id: UUID, request: Request, db: DB, context: SourceSync):
    return await sync_source(db, settings(request), source_id, context.user.id)


@router.get("/affected-products", response_model=list[AffectedProductIdentityOut])
async def affected_products_list(db: DB, _: VulnerabilityRead):
    return await list_affected_product_identities(db)


@router.get("/vulnerability-tags")
async def tags_catalog(db: DB, _: VulnerabilityRead, q: str = Query("", max_length=120)):
    return await tag_service.catalog(db, q)


@router.post("/vulnerabilities/{vulnerability_id}/tags", response_model=list[TagOut])
async def add_tag(
    vulnerability_id: UUID, payload: TagInput, db: DB, context: SourceWrite, _: VulnerabilityRead
):
    return await tag_service.edit_tag(db, context.user.id, vulnerability_id, payload.label, False)


@router.delete("/vulnerabilities/{vulnerability_id}/tags", response_model=list[TagOut])
async def remove_tag(
    vulnerability_id: UUID, payload: TagInput, db: DB, context: SourceWrite, _: VulnerabilityRead
):
    return await tag_service.edit_tag(db, context.user.id, vulnerability_id, payload.label, True)


@router.get("/vulnerabilities")
async def vulnerabilities_list(
    db: DB,
    context: VulnerabilityRead,
    tag: Annotated[list[str] | None, Query(max_length=8)] = None,
    view: Literal["all", "favorites", "changed"] = "all",
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None, max_length=200),
    anchor: UUID | None = None,
    since: AwareDatetime | None = None,
    snapshot: AwareDatetime | None = None,
    seek: bool = False,
):
    return await list_vulnerabilities(
        db, limit, offset, q, context.user.id, view, tag, anchor, seek, since, snapshot=snapshot
    )


@router.post("/vulnerabilities/bulk")
async def bulk_changes(payload: Batch, db: DB, context: VulnerabilityRead):
    return await apply_batch(db, context, payload)


@router.put("/vulnerabilities/{vulnerability_id}/favorite")
async def save_favorite(
    vulnerability_id: UUID, version: Annotated[int, Query(ge=1)], db: DB, context: VulnerabilityRead
):
    return await set_favorite(db, context.user.id, vulnerability_id, version)


@router.delete("/vulnerabilities/{vulnerability_id}/favorite")
async def remove_favorite(vulnerability_id: UUID, db: DB, context: VulnerabilityRead):
    return await set_favorite(db, context.user.id, vulnerability_id, None)


@router.get("/vulnerabilities/{vulnerability_id}", response_model=VulnerabilityDetailOut)
async def vulnerabilities_get(vulnerability_id: UUID, db: DB, _: VulnerabilityRead):
    return await get_vulnerability(db, vulnerability_id)


@router.get("/analytics/collection")
async def analytics_collection(
    db: DB,
    _source: SourceRead,
    _vulnerability: VulnerabilityRead,
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
):
    return await collection_report(db, hours)


@router.get("/vulnerabilities/{vulnerability_id}/timeline")
async def vulnerability_timeline(
    vulnerability_id: UUID,
    db: DB,
    context: VulnerabilityRead,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=10, ge=1, le=30),
):
    return await get_timeline(db, vulnerability_id, context.user.id, offset, limit)


TelegramWrite = Annotated[CurrentAuth, Depends(require_permission(permissions.TELEGRAM_WRITE))]


@router.get("/vulnerabilities/{vulnerability_id}/telegram")
async def preview_post(
    vulnerability_id: UUID, db: DB, _: VulnerabilityRead, context: TelegramWrite
):
    return await post_options(db, vulnerability_id)


@router.post("/vulnerabilities/{vulnerability_id}/telegram/translate")
async def translate_draft(
    vulnerability_id: UUID,
    request: Request,
    db: DB,
    _: VulnerabilityRead,
    context: TelegramWrite,
    draft: Annotated[str, Body(embed=True, min_length=1, max_length=4000)],
):
    from app.services.translation import translate_post

    if not await post_options(db, vulnerability_id):
        raise AppError(409, "NO_CHANNEL", "Нет доступного канала")
    translated = await translate_post(draft, settings(request).translation_dir)
    return {"text": translated, "changed": translated != draft}


@router.post("/vulnerabilities/{vulnerability_id}/telegram")
async def publish_post(
    vulnerability_id: UUID,
    chat_id: UUID,
    version: Annotated[int, Query(ge=1)],
    request: Request,
    db: DB,
    _: VulnerabilityRead,
    context: TelegramWrite,
    review_only: bool = False,
    scheduled_at: AwareDatetime | None = None,
    draft: Annotated[str | None, Body(embed=True, min_length=1, max_length=4000)] = None,
):
    return await send_post(
        db,
        settings(request),
        vulnerability_id,
        chat_id,
        version,
        context.user.id,
        review_only,
        draft,
        scheduled_at,
    )


@router.get("/analytics/heatmap")
async def heatmap_route(
    request: Request,
    db: DB,
    _: VulnerabilityRead,
    refresh: bool = False,
    days: int = Query(14, ge=1, le=30),
    tag: Annotated[list[str] | None, Query(max_length=8)] = None,
    minimum: float = Query(0, ge=0, le=10),
    maximum: float = Query(10, ge=0, le=10),
    unknown: bool = True,
    cell: str | None = Query(
        None, pattern=r"^\d{4}-\d{2}-\d{2}/(critical|high|medium|low|zero|none)$"
    ),
):
    if minimum > maximum:
        raise AppError(422, "CVSS_RANGE", "Нижняя граница CVSS превышает верхнюю")
    keys = tuple(sorted({tag_service.normalize(t).casefold() for t in tag or []}))
    key = ("heatmap", datetime.now(UTC).date(), days, keys, minimum, maximum, unknown, cell)
    return await request.app.state.reports.get(
        key, lambda: statistics.heatmap(db, days, tag, minimum, maximum, unknown, cell), refresh
    )


@router.get("/analytics/quality")
async def quality_route(
    db: DB, _: SourceRead, _v: VulnerabilityRead, days: int = Query(14, ge=1, le=30)
):
    return await statistics.quality(db, days)


@router.get("/vulnerabilities/{vulnerability_id}/lifecycle")
async def lifecycle_route(vulnerability_id: UUID, db: DB, context: VulnerabilityRead):
    return await statistics.lifecycle(
        db, vulnerability_id, publications=permissions.PUBLICATION_READ in context.permissions
    )


@router.get("/vulnerabilities/{vulnerability_id}/context/{provider}")
async def context_route(
    vulnerability_id: UUID,
    provider: Literal["epss", "cve"],
    request: Request,
    db: DB,
    _: VulnerabilityRead,
):
    from app.services.enrichment import context_series

    return await request.app.state.reports.get(
        (provider, vulnerability_id),
        lambda: context_series(db, vulnerability_id, settings(request), provider),
    )


@router.get("/analytics/new-records")
async def new_records(
    db: DB,
    context: VulnerabilityRead,
    since: AwareDatetime,
    tag: Annotated[list[str] | None, Query(max_length=8)] = None,
    view: Literal["all", "favorites", "changed"] = "all",
    q: str | None = Query(default=None, max_length=200),
):
    return await list_vulnerabilities(
        db, 1, 0, q, context.user.id, view, tag, since=since, count_only=True
    )


@router.get("/analytics/availability")
async def availability_report(db: DB, _: SourceRead, days: int = Query(14, ge=1, le=30)):
    return await statistics.availability(db, days)
