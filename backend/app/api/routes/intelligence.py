from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response

from app.api.deps import DB, CurrentAuth, require_permission
from app.core import permissions
from app.core.config import Settings
from app.schemas.common import ActionRequest
from app.schemas.intelligence import (
    SourceCreate,
    SourceOut,
    SourceUpdate,
    SyncResult,
    VulnerabilityDetailOut,
)
from app.services.intelligence import (
    create_source,
    delete_source,
    get_source,
    get_vulnerability,
    list_sources,
    list_vulnerabilities,
    source_to_out,
    sync_source,
    update_source,
)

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


@router.get("/vulnerabilities")
async def vulnerabilities_list(
    db: DB,
    _: VulnerabilityRead,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None, max_length=200),
):
    items, total = await list_vulnerabilities(db, limit, offset, q)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/vulnerabilities/{vulnerability_id}", response_model=VulnerabilityDetailOut)
async def vulnerabilities_get(vulnerability_id: UUID, db: DB, _: VulnerabilityRead):
    return await get_vulnerability(db, vulnerability_id)
