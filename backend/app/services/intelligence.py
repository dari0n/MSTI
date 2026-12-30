import asyncio
import hashlib
import json
from collections import defaultdict
from datetime import timedelta
from time import monotonic
from uuid import UUID

import httpx
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.connectors.builtin import CONNECTORS, ConnectorError
from app.core.config import Settings
from app.core.errors import AppError, not_found
from app.core.security import SecretBox
from app.models.base import utcnow
from app.models.intelligence import (
    SEARCH_VECTOR,
    SIMPLE_CONFIG,
    AffectedProduct,
    AffectedVersionRange,
    CVERecord,
    Favorite,
    Source,
    SourceFetchHistory,
    SourceHealth,
    SourceItem,
    Vulnerability,
    VulnerabilitySnapshot,
    VulnerabilitySource,
    VulnerabilityTag,
)
from app.schemas.intelligence import SourceCreate, SourceOut, SourceUpdate, SyncResult
from app.services import consolidate, enrichment, evidence
from app.services import tags as tag_service
from app.services.audit import add_audit
from app.services.categories import classify_categories, merge_categories, vulnerability_categories
from app.services.references import reference
from app.services.source_transport import source_client, validate_route
from app.services.statistics import possible_duplicates
from app.services.timeline import capture
from app.services.version_ranges import normalize_range, range_identity

DEFAULT_CONFIG = {
    "CISA_KEV": {},
    "NVD_CVE": {"results_per_page": 100},
    "OSV": {"cve_ids": []},
    "CVE_ORG": {"cve_ids": []},
    "GITHUB_ADVISORIES": {
        "results_per_page": 20,
        "max_pages": 3,
        "lookback_days": 7,
        "advisory_type": "reviewed",
        "cve_id": "",
    },
    "RSS_ATOM": {
        "feed_url": "https://security.access.redhat.com/data/meta/v1/rhsa.rss",
        "allowed_hosts": ["security.access.redhat.com"],
        "max_entries": 50,
    },
    "RED_HAT_CVE": {"cve_ids": []},
}
ENDPOINTS = {source_type: connector.endpoint for source_type, connector in CONNECTORS.items()}
CONFIG_KEYS = {
    "CISA_KEV": set(),
    "NVD_CVE": {"api_key", "results_per_page"},
    "OSV": {"cve_ids"},
    "CVE_ORG": {"cve_ids"},
    "GITHUB_ADVISORIES": {
        "token",
        "results_per_page",
        "max_pages",
        "lookback_days",
        "advisory_type",
        "cve_id",
    },
    "RSS_ATOM": {"feed_url", "allowed_hosts", "max_entries"},
    "RED_HAT_CVE": {"cve_ids"},
}
SECRET_CONFIG_KEYS = {"api_key", "token", "password"}


def validate_config_keys(source_type: str, config: dict) -> None:
    if not set(config) <= CONFIG_KEYS[source_type] | {"use_tor"}:
        raise AppError(
            422, "INVALID_SOURCE_CONFIG", "Invalid configuration", "Unsupported config key"
        )


def source_config(settings: Settings, source: Source, *, include_secret: bool = False) -> dict:
    if not source.config_ciphertext:
        return dict(DEFAULT_CONFIG[source.type])
    config = json.loads(SecretBox(settings.secret_key).decrypt(source.config_ciphertext))
    if include_secret:
        return config
    return {key: value for key, value in config.items() if key not in SECRET_CONFIG_KEYS}


def source_to_out(settings: Settings, source: Source) -> SourceOut:
    health = source.health
    return SourceOut(
        id=source.id,
        name=source.name,
        type=source.type,
        base_url=source.base_url,
        enabled=source.enabled,
        poll_interval_seconds=source.poll_interval_seconds,
        config=source_config(settings, source),
        tor_configured=bool(settings.tor_proxy),
        resource_version=source.version,
        health={
            "status": health.status if health else "NEVER_RUN",
            "consecutive_failures": health.consecutive_failures if health else 0,
            "last_started_at": health.last_started_at if health else None,
            "last_success_at": health.last_success_at if health else None,
            "last_error": health.last_error if health else None,
            "next_run_at": health.next_run_at if health else None,
            "item_count": health.item_count if health else 0,
        },
        created_at=source.created_at,
        updated_at=source.updated_at,
    )


async def get_source(db: AsyncSession, source_id: UUID) -> Source:
    source = await db.scalar(select(Source).where(Source.id == source_id))
    if source is None:
        raise not_found("Source")
    return source


async def list_sources(db: AsyncSession, settings: Settings) -> list[SourceOut]:
    result = await db.execute(select(Source).order_by(Source.name))
    return [source_to_out(settings, source) for source in result.scalars().unique()]


async def list_source_history(
    db: AsyncSession,
    source_id: UUID,
    limit: int,
    offset: int,
    status: str | None,
) -> tuple[list[SourceFetchHistory], int]:
    source = await get_source(db, source_id)
    filters = [SourceFetchHistory.source_id == source.id]
    if status:
        filters.append(SourceFetchHistory.status == status)
    total = await db.scalar(select(func.count()).select_from(SourceFetchHistory).where(*filters))
    result = await db.scalars(
        select(SourceFetchHistory)
        .where(*filters)
        .order_by(SourceFetchHistory.started_at.desc(), SourceFetchHistory.id.desc())
        .offset(offset)
        .limit(limit)
    )
    return list(result), total or 0


def source_item_to_out(item: SourceItem) -> dict:
    return {
        "id": item.id,
        "source_id": item.source_id,
        "external_id": item.external_id,
        "canonical_url": item.canonical_url,
        "content_hash": item.content_hash,
        "language": item.language,
        "source_published_at": item.source_published_at,
        "source_modified_at": item.source_modified_at,
        "fetched_at": item.fetched_at,
        "content_preview": item.content_text[:500],
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }


async def list_source_items(
    db: AsyncSession,
    source_id: UUID,
    limit: int,
    offset: int,
    query: str | None,
) -> tuple[list[dict], int]:
    source = await get_source(db, source_id)
    filters = [SourceItem.source_id == source.id]
    if query and query.strip():
        term = query.strip()
        filters.append(
            or_(
                SourceItem.external_id.icontains(term, autoescape=True),
                SourceItem.canonical_url.icontains(term, autoescape=True),
                SourceItem.content_text.icontains(term, autoescape=True),
            )
        )
    total = await db.scalar(select(func.count()).select_from(SourceItem).where(*filters))
    result = await db.scalars(
        select(SourceItem)
        .where(*filters)
        .order_by(SourceItem.fetched_at.desc(), SourceItem.id.desc())
        .offset(offset)
        .limit(limit)
    )
    return [source_item_to_out(item) for item in result], total or 0


async def get_source_item(db: AsyncSession, source_id: UUID, item_id: UUID) -> dict:
    source = await get_source(db, source_id)
    item = await db.scalar(
        select(SourceItem).where(
            SourceItem.id == item_id,
            SourceItem.source_id == source.id,
        )
    )
    if item is None:
        raise not_found("Source item")
    return {
        **source_item_to_out(item),
        "content_text": item.content_text,
        "raw_payload": item.raw_payload,
    }


def validate_connector_config(source_type: str, config: dict) -> None:
    validator = getattr(CONNECTORS[source_type], "validate_config", None)
    if validator is None:
        return
    try:
        validator(config)
    except ConnectorError as exc:
        raise AppError(422, "INVALID_SOURCE_CONFIG", "Invalid configuration", str(exc)) from exc


def source_base_url(source_type: str, config: dict) -> str:
    if source_type == "RSS_ATOM":
        return str(config["feed_url"])
    return ENDPOINTS[source_type]


async def create_source(
    db: AsyncSession, settings: Settings, payload: SourceCreate, actor_id: UUID
) -> Source:
    existing = await db.scalar(select(Source).where(Source.type == payload.type))
    if existing:
        raise AppError(
            409, "SOURCE_EXISTS", "Source exists", "This connector is already configured"
        )
    validate_config_keys(payload.type, payload.config)
    config = {**DEFAULT_CONFIG[payload.type], **payload.config}
    validate_connector_config(payload.type, config)
    validate_route(settings, payload.type, config)
    source = Source(
        name=payload.name,
        type=payload.type,
        base_url=source_base_url(payload.type, config),
        enabled=payload.enabled,
        poll_interval_seconds=payload.poll_interval_seconds,
        config_ciphertext=SecretBox(settings.secret_key).encrypt(json.dumps(config)),
    )
    source.health = SourceHealth(next_run_at=utcnow())
    db.add(source)
    await add_audit(
        db,
        actor_user_id=actor_id,
        action="source.create",
        target_type="source",
        target_id=str(source.id),
        after={"name": source.name, "type": source.type, "enabled": source.enabled},
    )
    await db.commit()
    await db.refresh(source)
    return source


async def update_source(
    db: AsyncSession, settings: Settings, source_id: UUID, payload: SourceUpdate, actor_id: UUID
) -> Source:
    source = await get_source(db, source_id)
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    if not changes:
        raise AppError(422, "EMPTY_UPDATE", "Укажите хотя бы одно изменение")
    config_update = changes.pop("config", None)
    if source.health and (
        changes.get("poll_interval_seconds", source.poll_interval_seconds)
        < source.poll_interval_seconds
        or (changes.get("enabled") and not source.enabled)
    ):
        source.health.next_run_at = utcnow()
    for field, value in changes.items():
        setattr(source, field, value)
    if config_update is not None:
        validate_config_keys(source.type, config_update)
        config = source_config(settings, source, include_secret=True)
        config.update(config_update)
        validate_connector_config(source.type, config)
        validate_route(settings, source.type, config)
        source.config_ciphertext = SecretBox(settings.secret_key).encrypt(json.dumps(config))
        source.base_url = source_base_url(source.type, config)
        if source.health:
            source.health.checkpoint = {}
            source.health.next_run_at = utcnow()
    source.version += 1
    await add_audit(
        db,
        actor_user_id=actor_id,
        action="source.update",
        target_type="source",
        target_id=str(source.id),
        after={"fields": sorted([*changes, *(["config"] if config_update is not None else [])])},
    )
    await db.commit()
    await db.refresh(source)
    return source


async def delete_source(db: AsyncSession, source_id: UUID, actor_id: UUID, reason: str) -> None:
    source = await get_source(db, source_id)
    item_count = await db.scalar(
        select(func.count()).select_from(SourceItem).where(SourceItem.source_id == source.id)
    )
    if item_count:
        source.enabled = False
        source.version += 1
    else:
        await db.delete(source)
    await add_audit(
        db,
        actor_user_id=actor_id,
        action="source.delete",
        target_type="source",
        target_id=str(source_id),
        after={"disabled": bool(item_count)},
        reason=reason,
    )
    await db.commit()


def content_hash(record) -> str:
    serialized = json.dumps(record.raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(serialized.encode()).hexdigest()


async def ingest_record(
    db: AsyncSession, source: Source, record, *, notify=True
) -> tuple[bool, bool]:
    digest = content_hash(record)
    item = await db.scalar(
        select(SourceItem).where(
            SourceItem.source_id == source.id, SourceItem.external_id == record.external_id
        )
    )
    created = item is None
    changed = created or item.content_hash != digest
    if item is None:
        item = SourceItem(source_id=source.id, external_id=record.external_id, content_hash=digest)
        db.add(item)
    item.canonical_url = record.url
    item.content_hash = digest
    item.source_published_at = record.published_at
    item.source_modified_at = record.modified_at
    item.fetched_at = utcnow()
    item.raw_payload = record.raw
    item.content_text = record.summary[:100_000]
    await db.flush()

    normalization_key = record.cve_id or record.external_id
    vulnerability = await db.scalar(
        select(Vulnerability)
        .where(Vulnerability.normalization_key == normalization_key)
        .with_for_update(of=Vulnerability)
    )
    linked_vulnerability = await db.scalar(
        select(Vulnerability)
        .join(VulnerabilitySource, VulnerabilitySource.vulnerability_id == Vulnerability.id)
        .where(VulnerabilitySource.source_item_id == item.id)
    )
    promoted = False
    if vulnerability is None and linked_vulnerability is not None and record.cve_id:
        if linked_vulnerability.cve is None:
            promoted = True
            vulnerability = linked_vulnerability
            vulnerability.normalization_key = record.cve_id
            vulnerability.record_type = "CVE"
            vulnerability.cve = CVERecord(cve_id=record.cve_id)
    elif (
        vulnerability is not None
        and linked_vulnerability is not None
        and linked_vulnerability.id != vulnerability.id
        and linked_vulnerability.cve is None
        and record.cve_id
    ):
        await consolidate.merge(db, linked_vulnerability, vulnerability)
    first_seen = vulnerability is None
    if first_seen:
        vulnerability = Vulnerability(
            record_type="CVE" if record.cve_id else "ADVISORY",
            normalization_key=normalization_key,
            title=record.title,
            canonical_summary=record.summary,
        )
        if record.cve_id:
            vulnerability.cve = CVERecord(cve_id=record.cve_id)
        else:
            vulnerability.cve = None
        db.add(vulnerability)
        await db.flush()
    if changed and (source.type in {"NVD_CVE", "CVE_ORG"} or not vulnerability.canonical_summary):
        vulnerability.title = record.title
        vulnerability.canonical_summary = record.summary
    vulnerability.last_seen_at = utcnow()
    if changed and not first_seen:
        vulnerability.version += 1
    cve = vulnerability.cve
    old_score = float(cve.cvss_score) if cve and cve.cvss_score is not None else None
    statement = evidence.statement(source.type, record)
    if cve is not None and changed:
        rows = [] if first_seen else await evidence.current(db, vulnerability.id, item.id)
        evidence.apply(cve, [*rows, (statement, record.published_at, record.modified_at)])
    if evidence.inactive(statement["status"]):
        record.products = []
    vulnerability.categories = merge_categories(
        vulnerability_categories(vulnerability),
        classify_categories(record.title, record.summary, record.cwe_ids),
    )
    link = await db.scalar(
        select(VulnerabilitySource).where(
            VulnerabilitySource.vulnerability_id == vulnerability.id,
            VulnerabilitySource.source_item_id == item.id,
        )
    )
    if link is None:
        db.add(VulnerabilitySource(vulnerability_id=vulnerability.id, source_item_id=item.id))
    if changed:
        db.add(
            VulnerabilitySnapshot(
                revision=vulnerability.version,
                vulnerability_id=vulnerability.id,
                source_item_id=item.id,
                content_hash=digest,
                snapshot_json={
                    "source_type": source.type,
                    "external_id": record.external_id,
                    "title": record.title,
                    "summary": record.summary,
                    "raw": record.raw,
                    "facts": capture(record),
                    "statement": statement,
                },
            )
        )
    if changed:
        await tag_service.sync_products(db, vulnerability.id, item.id, record.products)
    synced_products = []
    for product in record.products:
        vendor = str(product.get("vendor") or "")[:255]
        name = str(product.get("product") or "")[:255]
        cpe = str(product.get("cpe23") or "")[:1000]
        patch_status = str(product.get("patch_status") or "UNKNOWN")[:30]
        existing = await db.scalar(
            select(AffectedProduct).where(
                AffectedProduct.vulnerability_id == vulnerability.id,
                AffectedProduct.source_item_id == item.id,
                AffectedProduct.vendor == vendor,
                AffectedProduct.product == name,
                AffectedProduct.cpe23 == cpe,
            )
        )
        if existing is None:
            existing = AffectedProduct(
                vulnerability_id=vulnerability.id,
                source_item_id=item.id,
                vendor=vendor,
                product=name,
                cpe23=cpe,
                patch_status=patch_status,
                applicability_conditions=product.get("conditions") or {},
            )
            db.add(existing)
        else:
            existing.patch_status = patch_status
            existing.applicability_conditions = product.get("conditions") or {}
        synced_products.append((existing, product))
    await db.flush()
    retained = {row.id for row, _ in synced_products}
    for obsolete in await db.scalars(
        select(AffectedProduct).where(
            AffectedProduct.source_item_id == item.id, AffectedProduct.id.not_in(retained)
        )
    ):
        await db.delete(obsolete)
    existing_ranges = await db.execute(
        select(AffectedVersionRange)
        .join(AffectedProduct, AffectedProduct.id == AffectedVersionRange.affected_product_id)
        .where(AffectedProduct.source_item_id == item.id)
    )
    ranges_by_identity = {
        (item_range.affected_product_id, item_range.identity_hash): item_range
        for item_range in existing_ranges.scalars()
    }
    desired_identities = set()
    for affected_product, product in synced_products:
        for source_range in product.get("version_ranges") or []:
            normalized = normalize_range(source_range)
            if normalized is None:
                continue
            identity = range_identity(normalized)
            key = (affected_product.id, identity)
            if key in desired_identities:
                continue
            desired_identities.add(key)
            if key not in ranges_by_identity:
                db.add(
                    AffectedVersionRange(
                        affected_product_id=affected_product.id,
                        identity_hash=identity,
                        **normalized,
                    )
                )
    for key, item_range in ranges_by_identity.items():
        if key not in desired_identities:
            await db.delete(item_range)
    queued = None
    if changed and cve and not first_seen:
        from app.services.hourly import waiting

        queued = await waiting(db, vulnerability)
    if changed and (notify or queued):
        from app.services.intelligence_publications import enqueue_vulnerability_notifications

        await enqueue_vulnerability_notifications(
            db,
            vulnerability,
            first_seen=first_seen or promoted,
            previous_score=old_score,
            queued=queued,
            refresh_only=not notify,
        )
    return created, changed and not created


async def sync_source(
    db: AsyncSession,
    settings: Settings,
    source_id: UUID,
    actor_id: UUID | None = None,
    *,
    write_lock: asyncio.Lock | None = None,
    scheduled: bool = False,
) -> SyncResult:
    source = await get_source(db, source_id)
    started = utcnow()
    timer = monotonic()
    if source.health is None:
        source.health = SourceHealth()
        await db.flush()
    # Claim across API processes and Celery workers before releasing the transaction.
    h = SourceHealth
    claim = update(h).where(
        h.source_id == source_id,
        or_(
            h.status != "RUNNING",
            h.last_started_at.is_(None),
            h.last_started_at < started - timedelta(minutes=10),
        ),
    )
    if scheduled:
        claim = claim.where(
            or_(h.next_run_at.is_(None), h.next_run_at <= started),
            h.source.has(Source.enabled.is_(True)),
        )
    acquired = await db.scalar(
        claim.values(status="RUNNING", last_started_at=started)
        .returning(h.id)
        .execution_options(synchronize_session="fetch")
    )
    if acquired is None:
        return SyncResult(
            source_id=source_id,
            status="SKIPPED",
            items_received=0,
            items_created=0,
            items_updated=0,
            error="Сбор уже запущен или отложен",
        )
    await db.execute(
        update(SourceFetchHistory)
        .where(SourceFetchHistory.source_id == source_id, SourceFetchHistory.status == "RUNNING")
        .values(status="FAILED", finished_at=started, error="Истекло время ожидания сбора")
    )
    await db.refresh(source, ["health", "config_ciphertext", "poll_interval_seconds"])
    config_snapshot = source.config_ciphertext
    history = SourceFetchHistory(source_id=source.id, status="RUNNING", started_at=started)
    db.add(history)
    await db.commit()
    created = updated = received = 0
    error = None
    http_status = None
    history_id = history.id
    failure = None
    archive = []
    config = {}
    try:
        config = source_config(settings, source, include_secret=True)
        async with source_client(settings, source.type, config) as client:
            if config.get("use_tor"):
                config = {k: v for k, v in config.items() if k not in SECRET_CONFIG_KEYS}
            fetch_result = await CONNECTORS[source.type].fetch(
                client, config, source.health.checkpoint
            )
            if source.type == "NVD_CVE" and fetch_result.checkpoint and source.enabled:
                archive = await enrichment.supplement(db, source, client, config, fetch_result)
    except Exception as exc:
        failure = exc

    # Downloads overlap, but feeds can describe the same CVE.
    async with write_lock or asyncio.Lock():
        try:
            if failure is not None:
                raise failure
            records = fetch_result.records
            http_status = fetch_result.status
            headers = fetch_result.headers
            received = len(records)
            # Ignore a response from the old feed if its configuration changed in flight.
            current_config = await db.scalar(
                select(Source.config_ciphertext).where(Source.id == source_id).with_for_update()
            )
            # Lock in the same order as a replacement worker: health before history.
            await db.scalar(select(h.id).where(h.source_id == source_id).with_for_update())
            if (
                current_config != config_snapshot
                or await db.scalar(
                    select(SourceFetchHistory.status).where(SourceFetchHistory.id == history_id)
                )
                != "RUNNING"
            ):
                raise ConnectorError(
                    "Настройки источника изменились во время загрузки. Повторите сбор."
                )
            for record in records:
                was_created, was_updated = await ingest_record(db, source, record)
                created += int(was_created)
                updated += int(was_updated)
            for extra in archive:
                try:
                    async with db.begin_nested():
                        added = await enrichment.attach(db, source, extra)
                    created += int(added)
                    received += int(added)
                except Exception:
                    enrichment.logger.warning("nvd.archive.invalid", cve=extra.cve_id)
            source.health.status = "HEALTHY"
            source.health.consecutive_failures = 0
            source.health.last_success_at = utcnow()
            source.health.last_error = None
            source.health.item_count = await db.scalar(
                select(func.count())
                .select_from(SourceItem)
                .where(SourceItem.source_id == source.id)
            )
            if fetch_result.checkpoint is not None:
                source.health.checkpoint = fetch_result.checkpoint
            elif headers.get("etag"):
                source.health.checkpoint = {"etag": headers["etag"][:255]}
            has_backlog = bool((fetch_result.checkpoint or {}).get("next_cursor"))
            source.health.next_run_at = utcnow() + timedelta(
                seconds=0 if has_backlog else source.poll_interval_seconds
            )
            history.status = "SUCCEEDED"
        except Exception as exc:
            await db.rollback()
            created = updated = 0
            if isinstance(exc, ConnectorError) and exc.status is not None:
                http_status = exc.status
            await db.scalar(select(Source.id).where(Source.id == source_id).with_for_update())
            await db.scalar(select(h.id).where(h.source_id == source_id).with_for_update())
            history = await db.get(SourceFetchHistory, history_id)
            if history is None:
                return SyncResult(
                    source_id=source_id,
                    status="FAILED",
                    items_received=received,
                    items_created=0,
                    items_updated=0,
                    error="Источник удалён во время загрузки",
                )
            if history.status != "RUNNING":
                return SyncResult(
                    source_id=source_id,
                    status="FAILED",
                    items_received=0,
                    items_created=0,
                    items_updated=0,
                    error=history.error,
                )
            source = await get_source(db, source_id)
            error = (
                str(exc)[:1000]
                if isinstance(exc, ConnectorError)
                else f"{type(exc).__name__}: ошибка обработки данных источника"
            )
            if config.get("use_tor") and isinstance(exc, (ConnectorError, httpx.HTTPError)):
                if not isinstance(exc.__cause__, AppError):
                    error = (
                        "Tor · не удалось получить бюллетень. "
                        "Проверьте прокси и доступность источника."
                    )
                    if getattr(exc, "status", None):
                        http_status = exc.status
                        error += f" HTTP {http_status}"
            source.health.status = "ERROR"
            source.health.consecutive_failures += 1
            source.health.last_error = error
            source.health.next_run_at = utcnow() + timedelta(
                seconds=min(source.poll_interval_seconds, 300)
            )
            history.status = "FAILED"
            history.error = error
        history.http_status = http_status
        history.items_received = received
        history.items_created = created
        history.items_updated = updated
        history.duration_ms = int((monotonic() - timer) * 1000)
        history.finished_at = utcnow()
        await add_audit(
            db,
            actor_user_id=actor_id,
            actor_type="USER" if actor_id else "SYSTEM",
            action="source.sync",
            target_type="source",
            target_id=str(source.id),
            after={
                "status": history.status,
                "received": received,
                "created": created,
                "updated": updated,
            },
            reason=error,
        )
        await db.commit()
        return SyncResult(
            source_id=source.id,
            status=history.status,
            items_received=received,
            items_created=created,
            items_updated=updated,
            error=error,
        )


async def dispatch_due_sources(db: AsyncSession, settings: Settings) -> int:
    now = utcnow()
    stale_before = now - timedelta(minutes=10)
    result = await db.execute(
        select(Source)
        .join(Source.health)
        .where(
            Source.enabled.is_(True),
            or_(
                SourceHealth.status != "RUNNING",
                (SourceHealth.status == "RUNNING")
                & or_(
                    SourceHealth.last_started_at.is_(None),
                    SourceHealth.last_started_at < stale_before,
                ),
            ),
            or_(SourceHealth.next_run_at.is_(None), SourceHealth.next_run_at <= now),
        )
    )
    due = [source.id for source in result.scalars().unique()]
    if len(due) == 1:
        result = await sync_source(db, settings, due[0], scheduled=True)
        return int(result.status != "SKIPPED")
    elif due:
        # One source per built-in type. Release the scheduler's read transaction.
        await db.commit()
        sessions = async_sessionmaker(db.bind, expire_on_commit=False)
        lock = asyncio.Lock()

        async def run(key):
            async with sessions() as session:
                return await sync_source(session, settings, key, write_lock=lock, scheduled=True)

        async with asyncio.TaskGroup() as group:
            jobs = [group.create_task(run(key)) for key in due]
        return sum(job.result().status != "SKIPPED" for job in jobs)
    return 0


def feed_search(term: str, dialect: str):
    if term.startswith("=") and term[1:].strip():
        identifier = term[1:].strip()
        aliases = {identifier, identifier.upper()}
        return or_(
            Vulnerability.normalization_key.in_(aliases),
            Vulnerability.id.in_(
                select(CVERecord.vulnerability_id).where(CVERecord.cve_id.in_(aliases))
            ),
        )
    if term.startswith("words:") and term[6:].strip():
        phrase = term[6:].strip()
        if dialect == "postgresql":
            return SEARCH_VECTOR.bool_op("@@")(func.plainto_tsquery(SIMPLE_CONFIG, phrase))
        return and_(
            *(
                or_(
                    Vulnerability.title.icontains(word, autoescape=True),
                    Vulnerability.canonical_summary.icontains(word, autoescape=True),
                )
                for word in phrase.split()
            )
        )
    term = term.removeprefix("literal:") if term != "literal:" else term

    def contains(column):
        if dialect == "sqlite":
            return func.instr(func.lower(column), func.lower(term)) > 0
        return column.icontains(term, autoescape=True)

    fields = or_(
        contains(Vulnerability.title),
        contains(Vulnerability.normalization_key),
        contains(Vulnerability.canonical_summary),
    )
    aliases = select(CVERecord.vulnerability_id).where(contains(CVERecord.cve_id))
    # Keep the CVE lookup outside the OR so both relations can use their GIN indexes.
    # IN has set semantics even if the same ID matches both branches.
    candidates = select(Vulnerability.id).where(fields).union_all(aliases)
    return Vulnerability.id.in_(candidates)


async def list_vulnerabilities(
    db: AsyncSession,
    limit: int,
    offset: int,
    query: str | None,
    user_id: UUID,
    view: str,
    tags: list[str] | None = None,
    anchor: UUID | None = None,
    seek: bool = False,
    since=None,
    count_only=False,
    snapshot=None,
):
    seen = (
        select(Favorite.seen_version)
        .where(Favorite.user_id == user_id, Favorite.vulnerability_id == Vulnerability.id)
        .scalar_subquery()
    )
    filters = []
    for key in {tag_service.normalize(t).casefold() for t in tags or []}:
        filters.append(
            Vulnerability.id.in_(
                select(VulnerabilityTag.vulnerability_id).where(VulnerabilityTag.key == key)
            )
        )
    if view in {"favorites", "changed"}:
        favorites = select(Favorite.vulnerability_id).where(Favorite.user_id == user_id)
        filters.append(Vulnerability.id.in_(favorites))
        if view == "changed":
            filters.append(seen < Vulnerability.version)
    if query:
        filters.append(feed_search(query.strip(), db.get_bind().dialect.name))
    now = utcnow()
    count = select(func.count()).select_from(Vulnerability).where(*filters)
    first = Vulnerability.first_seen_at
    if count_only:
        return {"count": await db.scalar(count.where(first > since, first <= now))}
    cutoff = min(now, snapshot) if snapshot else now
    filters.append(first <= cutoff)
    count = count.where(first <= cutoff)
    position = None
    if anchor:
        point = await db.scalar(select(first).where(*filters, Vulnerability.id == anchor))
        if point is not None:
            position = await db.scalar(
                count.where(or_(first > point, (first == point) & (Vulnerability.id < anchor)))
            )
            if seek:
                offset = position // limit * limit
    new_count = await db.scalar(count.where(first > since, first <= now)) if since else 0
    total = await db.scalar(count)
    if offset >= total:
        offset = max(0, (total - 1) // limit * limit)
    statement = (
        select(Vulnerability, seen)
        .where(*filters)
        .order_by(first.desc(), Vulnerability.id)
        .offset(offset)
        .limit(limit)
    )
    result = await db.execute(statement)
    vulnerabilities = result.unique().all()
    ids = [v.id for v, _ in vulnerabilities]
    duplicates = await possible_duplicates(db, ids)
    by_id = await tag_service.tags_for(db, ids)
    citations = await citations_for(db, ids)
    output = []
    for vulnerability, prior in vulnerabilities:
        item = vulnerability_to_out(vulnerability, citations[vulnerability.id])
        item.update(
            version=vulnerability.version,
            possible_duplicates=duplicates.get(vulnerability.id, []),
            tags=by_id.get(vulnerability.id, []),
            favorite=prior is not None,
            changed=prior is not None and prior < vulnerability.version,
        )
        output.append(item)
    return {
        "items": output,
        "total": total,
        "limit": limit,
        "offset": offset,
        "position": position,
        "as_of": cutoff,
        "new_count": new_count,
    }


async def citations_for(db: AsyncSession, ids: list[UUID]):
    grouped = defaultdict(list)
    if ids:
        rows = await db.execute(
            select(
                VulnerabilitySource.vulnerability_id,
                Source.type,
                SourceItem.canonical_url,
                SourceItem.source_published_at,
                SourceItem.source_modified_at,
            )
            .select_from(VulnerabilitySource)
            .join(SourceItem, SourceItem.id == VulnerabilitySource.source_item_id)
            .join(Source, Source.id == SourceItem.source_id)
            .where(VulnerabilitySource.vulnerability_id.in_(ids))
            .order_by(
                SourceItem.source_published_at.asc().nulls_last(),
                Source.type,
                SourceItem.canonical_url,
            )
        )
        for vid, kind, url, published, modified in rows:
            grouped[vid].append((kind, url, published, modified))
    return grouped


def vulnerability_to_out(vulnerability: Vulnerability, citations: list) -> dict:
    cve = vulnerability.cve
    source_types = [kind for kind, _, _, _ in citations]
    links = {}
    for kind, url, date, _ in citations:
        if link := reference(url, kind):
            links.setdefault(
                (kind, url), dict(**link, published_at=None if kind == "CISA_KEV" else date)
            )
    published_at = cve.published_at if cve and set(source_types) != {"CISA_KEV"} else None
    modified_at = cve.last_modified_at if cve else None
    if cve is None:
        published_at = next((date for _, _, date, _ in citations if date is not None), None)
        modified_at = max((date for _, _, _, date in citations if date is not None), default=None)
    return {
        "id": vulnerability.id,
        "record_type": vulnerability.record_type,
        "cve_id": cve.cve_id if cve else None,
        "advisory_id": vulnerability.normalization_key if cve is None else None,
        "title": vulnerability.title,
        "canonical_summary": vulnerability.canonical_summary,
        "cvss_score": float(cve.cvss_score) if cve and cve.cvss_score is not None else None,
        "cvss_version": cve.cvss_version if cve else None,
        "cvss_vector": cve.cvss_vector if cve else None,
        "cvss_source": cve.cvss_source if cve else None,
        "cve_status": cve.cve_status if cve else None,
        "cwe_ids": (cve.cwe_ids or []) if cve else [],
        "categories": vulnerability_categories(vulnerability),
        "published_at": published_at,
        "last_modified_at": modified_at,
        "first_seen_at": vulnerability.first_seen_at,
        "last_seen_at": vulnerability.last_seen_at,
        "sources": sorted(set(source_types)),
        "source_links": list(links.values()),
    }


async def get_vulnerability(db: AsyncSession, vulnerability_id: UUID) -> dict:
    vulnerability = await db.get(Vulnerability, vulnerability_id)
    if vulnerability is None:
        raise not_found("Vulnerability")
    citations = await citations_for(db, [vulnerability_id])
    output = vulnerability_to_out(vulnerability, citations[vulnerability_id])
    output["version"] = vulnerability.version
    output["assessments"] = evidence.resolve(await evidence.current(db, vulnerability_id))[1]
    output["tags"] = (await tag_service.tags_for(db, [vulnerability.id])).get(vulnerability.id, [])
    products = await db.execute(
        select(AffectedProduct)
        .where(AffectedProduct.vulnerability_id == vulnerability.id)
        .order_by(
            AffectedProduct.vendor,
            AffectedProduct.product,
            AffectedProduct.cpe23,
            AffectedProduct.id,
        )
    )
    output["affected_products"] = [
        {
            "vendor": product.vendor,
            "product": product.product,
            "cpe23": product.cpe23,
            "patch_status": product.patch_status,
            "conditions": product.applicability_conditions,
            "version_ranges": [
                {
                    key: getattr(item_range, key)
                    for key in (
                        "id",
                        "version_scheme",
                        "status",
                        "introduced",
                        "fixed",
                        "last_affected",
                        "start_including",
                        "start_excluding",
                        "end_including",
                        "end_excluding",
                        "excluded_versions",
                        "exact_versions",
                        "all_versions",
                    )
                }
                for item_range in product.version_ranges
            ],
        }
        for product in products.scalars()
    ]
    output["snapshots_count"] = await db.scalar(
        select(func.count())
        .select_from(VulnerabilitySnapshot)
        .where(VulnerabilitySnapshot.vulnerability_id == vulnerability.id)
    )
    return output


async def list_affected_product_identities(db: AsyncSession) -> list[dict]:
    result = await db.execute(
        select(AffectedProduct.vendor, AffectedProduct.product)
        .where(AffectedProduct.product != "")
        .distinct()
        .order_by(AffectedProduct.vendor, AffectedProduct.product)
        .limit(1000)
    )
    return [{"vendor": vendor, "product": product} for vendor, product in result]
