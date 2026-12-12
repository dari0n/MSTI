from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.base import utcnow
from app.models.intelligence import (
    AffectedProduct,
    SourceItem,
    Vulnerability,
    VulnerabilitySource,
)
from app.models.moderation import ModerationHistory, ModerationItem
from app.models.telegram import Publication, TelegramChat, TelegramChatSettings
from app.services.audit import add_audit
from app.services.categories import matches_category_filter, vulnerability_categories
from app.services.chats import matches_vendor_product_filter, publishing_globally_enabled

ALERT_KIND = "VULNERABILITY_ALERT"


def cvss_severity(value) -> str | None:
    """Map an official CVSS score to the chat's threshold bands; never invent a score."""
    if value is None:
        return None
    score = float(value)
    if not 0 <= score <= 10:
        return None
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "INFORMATIONAL"


def intelligence_delivery_key(chat_id: UUID, vulnerability: Vulnerability) -> str:
    return f"intelligence:{chat_id}:{vulnerability.id}:{vulnerability.version}:{ALERT_KIND}"


def _chat_is_blocked(chat: TelegramChat) -> bool:
    blocked_until = chat.blocked_until
    if blocked_until is None:
        return False
    now = utcnow()
    if blocked_until.tzinfo is None:
        now = now.replace(tzinfo=None)
    return blocked_until > now


def _explicitly_unaffected(product: AffectedProduct) -> bool:
    fix_state = str(product.applicability_conditions.get("fix_state") or "").casefold()
    if fix_state == "not affected":
        return True
    return any(item.status == "UNAFFECTED" and item.all_versions for item in product.version_ranges)


def _matching_products(
    products: list[AffectedProduct], filters: list[dict]
) -> list[AffectedProduct]:
    candidates = [
        product
        for product in products
        if product.product.strip() and not _explicitly_unaffected(product)
    ]
    if not filters:
        return candidates
    return [
        product
        for product in candidates
        if matches_vendor_product_filter(product.vendor, product.product, filters)
    ]


def _product_label(product: AffectedProduct) -> str:
    return " / ".join(value for value in (product.vendor.strip(), product.product.strip()) if value)


def _range_label(product: AffectedProduct) -> str | None:
    labels = []
    for item in product.version_ranges:
        if item.status == "UNAFFECTED":
            continue
        if item.exact_versions:
            labels.append("точно: " + ", ".join(item.exact_versions[:8]))
        elif item.all_versions:
            labels.append("все версии")
        else:
            parts = []
            if item.introduced:
                parts.append(f"с {item.introduced}")
            if item.fixed:
                parts.append(f"исправлено в {item.fixed}")
            if item.last_affected:
                parts.append(f"последняя уязвимая {item.last_affected}")
            if item.start_including:
                parts.append(f"от {item.start_including} включительно")
            if item.start_excluding:
                parts.append(f"после {item.start_excluding}")
            if item.end_including:
                parts.append(f"до {item.end_including} включительно")
            if item.end_excluding:
                parts.append(f"до {item.end_excluding} не включительно")
            if parts:
                labels.append("; ".join(parts))
        if len(labels) == 3:
            break
    return "; ".join(labels) or None


def render_vulnerability_alert(
    vulnerability: Vulnerability,
    products: list[AffectedProduct],
    source_urls: list[str],
    severity: str | None,
) -> str:
    cve = vulnerability.cve
    identifier = cve.cve_id if cve else vulnerability.normalization_key
    heading = severity or "ТРЕБУЕТСЯ ПРОВЕРКА"
    lines = [f"🚨 {heading} — {identifier}", "", vulnerability.title]
    if products:
        lines.extend(["", "Продукты: " + ", ".join(_product_label(item) for item in products[:5])])
        range_labels = [
            f"{_product_label(product)}: {label}"
            for product in products[:5]
            if (label := _range_label(product))
        ]
        if range_labels:
            lines.extend(["", "Затронутые версии:", *range_labels])
    if cve and cve.cvss_score is not None:
        version = f" (CVSS {cve.cvss_version})" if cve.cvss_version else ""
        lines.extend(["", f"Официальный CVSS: {float(cve.cvss_score):.1f}{version}"])
    else:
        lines.extend(["", "Официальный CVSS отсутствует; severity не назначался автоматически."])
    if vulnerability.canonical_summary:
        lines.extend(["", "Описание источника:", vulnerability.canonical_summary[:1600]])
    if cve and cve.published_at:
        lines.extend(["", f"Дата публикации: {cve.published_at.date().isoformat()}"])
    if source_urls:
        lines.extend(["", "Источники:", *source_urls[:3]])
    lines.extend(["", "Проверьте затронутые версии и рекомендации в первоисточниках."])
    text = "\n".join(lines)
    if len(text) > 4000:
        text = text[:3950].rstrip() + "\n…\nПолное описание доступно в MailSec Intelligence."
    return text


def vulnerability_alert_payload(
    vulnerability: Vulnerability,
    products: list[AffectedProduct],
    source_urls: list[str],
    severity: str | None,
) -> dict:
    cve = vulnerability.cve
    return {
        "subject": cve.cve_id if cve else vulnerability.normalization_key,
        "vulnerability_id": str(vulnerability.id),
        "revision": vulnerability.version,
        "severity": severity,
        "categories": vulnerability_categories(vulnerability),
        "matched_products": [
            {"vendor": item.vendor, "product": item.product} for item in products[:10]
        ],
        "text": render_vulnerability_alert(vulnerability, products, source_urls, severity),
    }


async def enqueue_vulnerability_notifications(
    db: AsyncSession, vulnerability: Vulnerability
) -> list[Publication]:
    """Create automatic outbox alerts and moderation items in the ingestion transaction."""
    if not await publishing_globally_enabled(db):
        return []
    cve = vulnerability.cve
    raw_score = cve.cvss_score if cve else None
    severity = cvss_severity(raw_score)
    categories = vulnerability_categories(vulnerability)
    products = list(
        (
            await db.scalars(
                select(AffectedProduct).where(AffectedProduct.vulnerability_id == vulnerability.id)
            )
        ).all()
    )
    source_urls = list(
        dict.fromkeys(
            (
                await db.scalars(
                    select(SourceItem.canonical_url)
                    .join(VulnerabilitySource, VulnerabilitySource.source_item_id == SourceItem.id)
                    .where(VulnerabilitySource.vulnerability_id == vulnerability.id)
                    .where(SourceItem.canonical_url.is_not(None))
                )
            ).all()
        )
    )
    chats = list(
        (
            await db.scalars(
                select(TelegramChat)
                .join(TelegramChatSettings, TelegramChatSettings.chat_id == TelegramChat.id)
                .where(
                    TelegramChat.enabled.is_(True),
                    TelegramChat.removed_at.is_(None),
                )
                .options(selectinload(TelegramChat.settings))
            )
        ).all()
    )
    created = []
    for chat in chats:
        settings = chat.settings
        if _chat_is_blocked(chat):
            continue
        if severity is not None and severity not in settings.severity_filter:
            continue
        if not matches_category_filter(categories, settings.category_filter):
            continue
        matching_products = _matching_products(products, settings.vendor_product_filter)
        if settings.vendor_product_filter and not matching_products:
            continue
        delivery_key = intelligence_delivery_key(chat.id, vulnerability)
        existing = await db.scalar(
            select(Publication.id).where(Publication.delivery_key == delivery_key)
        )
        if existing is not None:
            continue
        payload = vulnerability_alert_payload(
            vulnerability, matching_products, source_urls, severity
        )
        requires_review = settings.publication_mode == "APPROVAL_REQUIRED" or severity is None
        if requires_review:
            reason_code = (
                "APPROVAL_REQUIRED"
                if severity is not None
                else "MISSING_CVSS"
                if raw_score is None
                else "INVALID_CVSS"
            )
            existing_item = await db.scalar(
                select(ModerationItem.id).where(
                    ModerationItem.chat_id == chat.id,
                    ModerationItem.vulnerability_id == vulnerability.id,
                    ModerationItem.vulnerability_revision == vulnerability.version,
                    ModerationItem.kind == ALERT_KIND,
                )
            )
            if existing_item is not None:
                continue
            item = ModerationItem(
                chat_id=chat.id,
                vulnerability_id=vulnerability.id,
                vulnerability_revision=vulnerability.version,
                kind=ALERT_KIND,
                subject=payload["subject"],
                title=vulnerability.title,
                severity=severity,
                reason_code=reason_code,
                payload=payload,
                status="PENDING",
            )
            db.add(item)
            try:
                async with db.begin_nested():
                    await db.flush()
            except IntegrityError:
                continue
            db.add(
                ModerationHistory(
                    item_id=item.id,
                    action="SUBMITTED",
                    actor_user_id=None,
                    reason=reason_code,
                )
            )
            await add_audit(
                db,
                actor_user_id=None,
                actor_type="SYSTEM",
                action="moderation.intelligence.enqueue",
                target_type="moderation_item",
                target_id=str(item.id),
                after={
                    "chat_id": str(chat.id),
                    "vulnerability_id": str(vulnerability.id),
                    "revision": vulnerability.version,
                    "reason_code": reason_code,
                },
            )
            continue
        publication = Publication(
            chat_id=chat.id,
            delivery_key=delivery_key,
            kind=ALERT_KIND,
            payload=payload,
            status="PENDING",
            publication_reason=f"Automatic intelligence alert for revision {vulnerability.version}",
            requested_by_user_id=None,
            attempt_count=0,
        )
        db.add(publication)
        try:
            async with db.begin_nested():
                await db.flush()
        except IntegrityError:
            continue
        await add_audit(
            db,
            actor_user_id=None,
            actor_type="SYSTEM",
            action="telegram.intelligence.enqueue",
            target_type="telegram_publication",
            target_id=str(publication.id),
            after={
                "chat_id": str(chat.id),
                "vulnerability_id": str(vulnerability.id),
                "revision": vulnerability.version,
                "severity": severity,
            },
        )
        created.append(publication)
    return created
