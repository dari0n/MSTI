import re
from datetime import UTC, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.connectors.builtin import CVE_ID_PATTERN
from app.core.errors import conflict, not_found
from app.models.base import utcnow
from app.models.intelligence import (
    AffectedProduct,
    SourceItem,
    Vulnerability,
    VulnerabilitySource,
)
from app.models.moderation import ModerationHistory, ModerationItem
from app.models.system import SystemSetting
from app.models.telegram import Publication, TelegramChat, TelegramChatSettings
from app.services.audit import add_audit
from app.services.categories import matches_category_filter, vulnerability_categories
from app.services.chats import (
    assert_chat_can_receive,
    get_chat,
    matches_vendor_product_filter,
    publishing_globally_enabled,
)
from app.services.evidence import inactive
from app.services.hourly import DIRECT, PRIORITY, route_priority
from app.services.post_template import render_template
from app.services.references import publication_links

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
    if product.applicability_conditions.get("vulnerable") is False:
        return True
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


def short_description(text: str) -> str:
    """Keep complete introductory sentences and leave full evidence in the card."""
    text = " ".join(text.split())
    sentences = re.split(r"(?<=[.!?])\s+(?=[A-ZА-ЯЁ])", text)
    # Avoid a wall of method names. Retain the impact and the vendor's fix, if stated.
    useful = [s for s in sentences[1:] if not re.search(r"\S{96,}", s)]
    fix = next(
        (
            s
            for s in useful
            if re.search(
                r"\b(?:upgrading to version|fixed in|patched in|resolved in|upgrade to)\s+v?\d",
                s,
                re.I,
            )
        ),
        None,
    )
    selected = useful[:2]
    if fix and fix not in selected:
        selected = selected[:1] + [fix]
    result = re.sub(r"\S{96,}", "[…]", sentences[0])
    for sentence in selected:
        if len(result) + len(sentence) > 460:
            break
        result += " " + sentence
    if len(result) > 460:
        return result[:460].rsplit(" ", 1)[0] + "…"
    return result


def render_vulnerability_alert(
    vulnerability: Vulnerability,
    products: list[AffectedProduct],
    source_urls: list[str],
    severity: str | None,
    template: str = "",
) -> str:
    cve = vulnerability.cve
    identifier = cve.cve_id if cve else vulnerability.normalization_key
    heading = severity or "ТРЕБУЕТСЯ ПРОВЕРКА"
    fields = {
        "heading": f"🚨 {heading} — {identifier}",
        "title": vulnerability.title,
        "advice": "Рекомендуем:\n🔵 Сверьте версию продукта с бюллетенем поставщика.\n"
        "🔵 Проверьте наличие исправлений и временных мер защиты.",
    }
    if products:
        fields["products"] = "Продукты: " + ", ".join(_product_label(item) for item in products[:5])
        range_labels = [
            f"{_product_label(product)}: {label}"
            for product in products[:5]
            if (label := _range_label(product))
        ]
        if range_labels:
            fields["versions"] = "Затронутые версии:\n" + "\n".join(range_labels)
    if cve and cve.cvss_score is not None:
        version = f" (CVSS {cve.cvss_version})" if cve.cvss_version else ""
        fields["cvss"] = f"Официальный CVSS: {float(cve.cvss_score):.1f}{version}"
    else:
        fields["cvss"] = "Оценка CVSS отсутствует. Требуется проверка аналитика."
    if vulnerability.canonical_summary:
        fields["summary"] = "Описание источника:\n" + vulnerability.canonical_summary[:1600]
    if cve and cve.published_at:
        fields["date"] = f"Дата публикации: {cve.published_at.date().isoformat()}"
    source_urls = publication_links(source_urls)
    if source_urls:
        fields["sources"] = "Источники:\n" + "\n".join(source_urls[:3])
    if not template:
        title = fields["title"].removeprefix(identifier).lstrip(": —-")
        if (
            not title
            or (vulnerability.canonical_summary or "").startswith(title.rstrip("…"))
            or (len(title) > 120 and "summary" in fields)
        ):
            fields.pop("title")
        else:
            fields["title"] = title
        if "summary" in fields:
            fields["summary"] = "Описание источника:\n🔵 " + short_description(
                vulnerability.canonical_summary
            )
        template = (
            "{heading}\n\n{title}\n\n{products}\n\n{cvss}\n\n{summary}"
            "\n\n{versions}\n\n{advice}\n\n{date}\n\n{sources}"
        )
    return render_template(template, fields)


def vulnerability_alert_payload(
    vulnerability: Vulnerability,
    products: list[AffectedProduct],
    source_urls: list[str],
    severity: str | None,
    template: str = "",
) -> dict:
    cve = vulnerability.cve
    return {
        "parse_mode": "MarkdownV2",
        "subject": cve.cve_id if cve else vulnerability.normalization_key,
        "vulnerability_id": str(vulnerability.id),
        "revision": vulnerability.version,
        "score": float(cve.cvss_score) if cve and cve.cvss_score is not None else None,
        "severity": severity,
        "categories": vulnerability_categories(vulnerability),
        "matched_products": [
            {"vendor": item.vendor, "product": item.product} for item in products[:10]
        ],
        "text": render_vulnerability_alert(
            vulnerability, products, source_urls, severity, template
        ),
    }


async def auto_first_enabled(db: AsyncSession) -> bool:
    return (
        await db.scalar(
            select(SystemSetting.value).where(SystemSetting.key == "telegram.auto_first")
        )
        is True
    )


async def candidates(db: AsyncSession, vulnerability: Vulnerability, target: UUID | None = None):
    if not await publishing_globally_enabled(db):
        return
    cve = vulnerability.cve
    if cve and inactive(cve.cve_status):
        return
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
                    TelegramChat.id == target if target else True,
                    TelegramChat.removed_at.is_(None),
                )
                .options(selectinload(TelegramChat.settings))
            )
        ).all()
    )
    for chat in chats:
        settings = chat.settings
        if _chat_is_blocked(chat):
            continue
        if settings.publication_mode in DIRECT:
            payload = vulnerability_alert_payload(
                vulnerability,
                _matching_products(products, []),
                source_urls,
                severity,
                settings.post_template,
            )
            payload["live_cve"] = True
            payload["mode"] = settings.publication_mode
            payload["links"] = publication_links(source_urls)[:3]
            yield chat, payload, False
            continue
        if severity is not None and severity not in settings.severity_filter:
            continue
        if not matches_category_filter(categories, settings.category_filter):
            continue
        matching_products = _matching_products(products, settings.vendor_product_filter)
        if settings.vendor_product_filter and not matching_products:
            continue
        payload = vulnerability_alert_payload(
            vulnerability, matching_products, source_urls, severity, settings.post_template
        )
        requires_review = settings.publication_mode == "APPROVAL_REQUIRED" or severity is None
        yield chat, payload, requires_review


async def enqueue_vulnerability_notifications(
    db: AsyncSession,
    vulnerability: Vulnerability,
    *,
    first_seen: bool = False,
    previous_score: float | None = None,
    target: UUID | None = None,
    actor: UUID | None = None,
    draft: str | None = None,
    queued: dict | None = None,
    refresh_only: bool = False,
) -> list[Publication]:
    created = []
    if first_seen and not target and vulnerability.cve and vulnerability.cve.published_at:
        date = vulnerability.cve.published_at
        if (date if date.tzinfo else date.replace(tzinfo=UTC)) < utcnow() - timedelta(days=1):
            return []
    automatic = first_seen and await auto_first_enabled(db)
    async for chat, payload, requires_review in candidates(db, vulnerability, target):
        pending = None
        refreshing = (queued or {}).get(chat.id)
        if refresh_only and not refreshing:
            continue
        if payload.get("live_cve") and target is None:
            cve = vulnerability.cve
            if not cve or not CVE_ID_PATTERN.fullmatch(cve.cve_id):
                continue
            score = float(cve.cvss_score) if payload["severity"] else None
            if not automatic:
                if not refreshing and (
                    not chat.settings.edit_updates
                    or score is None
                    or score == previous_score
                    or not await auto_first_enabled(db)
                ):
                    continue
                # Never overwrite an analyst's draft. Fold rapid changes into an unsent alert.
                pending = await db.scalar(
                    select(Publication)
                    .where(
                        Publication.chat_id == chat.id,
                        Publication.kind == ALERT_KIND,
                        Publication.status.in_(["PENDING", "RETRY_SCHEDULED"]),
                        Publication.payload["vulnerability_id"].as_string()
                        == str(vulnerability.id),
                        Publication.payload["live_cve"].as_boolean().is_(True),
                        Publication.payload["automatic_first"].as_boolean().is_(True),
                    )
                    .order_by(Publication.created_at.desc())
                    .limit(1)
                    .with_for_update()
                )
            payload["event"] = (
                "new"
                if automatic
                or (refreshing == "new")
                or (pending and pending.payload.get("event") != "score")
                else "score"
            )
            if payload["event"] == "score":
                payload["before"] = pending.payload.get("before") if pending else previous_score
            if chat.settings.publication_mode == PRIORITY and await route_priority(
                db, chat, payload, score, pending
            ):
                continue
            if payload["event"] == "new":
                if not chat.settings.post_template:
                    badge = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(
                        payload["severity"], "🔵"
                    )
                    _, _, body = payload["text"].partition("\n")
                    if chat.settings.publication_mode == PRIORITY:
                        payload["brief"] = True
                        # Avoid boilerplate and an English headline repeated above the summary.
                        body = "\n\n".join(
                            part
                            for part in body.strip().split("\n\n")
                            if part.startswith(
                                (
                                    "Продукты:",
                                    "Затронутые версии:",
                                    "Официальный CVSS:",
                                    "Описание источника:",
                                    "Дата публикации:",
                                    "Источники:",
                                )
                            )
                            or not vulnerability.canonical_summary
                            and not part.startswith("Рекомендуем:")
                        )
                        body = "\n" + body
                    payload["text"] = f"{badge} Новая уязвимость · {cve.cve_id}\n{body}".replace(
                        "Оценка CVSS отсутствует. Требуется проверка аналитика.",
                        "CVSS пока не опубликован.",
                    )
            else:
                before = payload["before"]
                if before == score and pending:
                    pending.status = "BLOCKED"
                    pending.last_error = "CVSS reverted before delivery"
                    continue
                payload["event"] = "score"
                title = "Опубликована оценка CVSS" if before is None else "Изменилась оценка CVSS"
                change = f"{before:.1f} → {score:.1f}" if before is not None else f"{score:.1f}"
                version = f" · CVSS {cve.cvss_version}" if cve.cvss_version else ""
                links = (
                    "\n".join(payload["links"]) or f"https://www.cve.org/CVERecord?id={cve.cve_id}"
                )
                payload["text"] = (
                    f"📊 {title} · {cve.cve_id}\n\n🔵 {change}{version} · {payload['severity']}"
                    f"\n\nИсточники:\n{links[:3000]}"
                )
        elif not requires_review and not (target or automatic):
            if not chat.settings.edit_updates or not await auto_first_enabled(db):
                continue
            original = await db.scalar(
                select(Publication)
                .where(
                    Publication.chat_id == chat.id,
                    Publication.kind == ALERT_KIND,
                    Publication.status.in_(["SENT", "PENDING", "RETRY_SCHEDULED"]),
                    Publication.payload["vulnerability_id"].as_string() == str(vulnerability.id),
                    Publication.payload["automatic_first"].as_boolean().is_(True),
                )
                .order_by(Publication.created_at.desc())
                .with_for_update()
                .limit(1)
            )
            if (
                not original
                or original.payload["revision"] >= vulnerability.version
                or (original.status == "SENT" and original.payload["text"] == payload["text"])
            ):
                continue
            if original.status == "SENT":
                if not original.telegram_message_id:
                    continue
                payload["edit_id"] = original.telegram_message_id
            else:
                pending = original
                if original.payload.get("edit_id"):
                    payload["edit_id"] = original.payload["edit_id"]
        severity = payload["severity"]
        raw_score = vulnerability.cve.cvss_score if vulnerability.cve else None
        delivery_key = intelligence_delivery_key(chat.id, vulnerability)
        existing = await db.scalar(
            select(Publication.id).where(Publication.delivery_key == delivery_key)
        )
        if existing is not None:
            continue
        existing_item = await db.scalar(
            select(ModerationItem.id).where(
                ModerationItem.chat_id == chat.id,
                ModerationItem.vulnerability_id == vulnerability.id,
                ModerationItem.vulnerability_revision == vulnerability.version,
                ModerationItem.kind == ALERT_KIND,
            )
        )
        if existing_item is not None and not (payload.get("live_cve") and target):
            continue
        if requires_review:
            reason_code = (
                "APPROVAL_REQUIRED"
                if severity is not None
                else "MISSING_CVSS"
                if raw_score is None
                else "INVALID_CVSS"
            )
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
            try:
                async with db.begin_nested():
                    db.add(item)
                    await db.flush()
            except IntegrityError:
                continue
            db.add(
                ModerationHistory(
                    item_id=item.id,
                    action="SUBMITTED",
                    actor_user_id=actor,
                    reason=reason_code,
                )
            )
            await add_audit(
                db,
                actor_user_id=actor,
                actor_type="USER" if actor else "SYSTEM",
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
        if draft is not None and target and actor:
            if not draft.strip() or len(draft.encode("utf-16-le")) > 8000:
                raise conflict("POST_SIZE", "Проверьте длину поста (до 4000 символов).")
            if draft.splitlines()[0] != payload["text"].splitlines()[0]:
                raise conflict("POST_HEADER", "Обновите карточку и сохраните исходный заголовок.")
            payload["text"] = draft
        if chat.settings.language == "ru":
            payload["translate_ru"] = True
        payload["automatic_first"] = target is None
        if pending:
            # Coalesce revisions while a post waits through quiet hours or a retry.
            pending.payload = payload
            pending.delivery_key = delivery_key
            pending.publication_reason = f"Updated queued alert to revision {vulnerability.version}"
            await db.flush()
            continue
        publication = Publication(
            chat_id=chat.id,
            delivery_key=delivery_key,
            kind=ALERT_KIND,
            payload=payload,
            status="PENDING",
            publication_reason="Manual Telegram post"
            if actor
            else f"Automatic intelligence alert for revision {vulnerability.version}",
            requested_by_user_id=actor,
            attempt_count=0,
        )
        try:
            async with db.begin_nested():
                db.add(publication)
                await db.flush()
        except IntegrityError:
            continue
        await add_audit(
            db,
            actor_user_id=actor,
            actor_type="USER" if actor else "SYSTEM",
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


async def post_options(db, vulnerability_id):
    record = await db.get(Vulnerability, vulnerability_id)
    if record is None:
        raise not_found("Vulnerability")
    options = [
        {
            "id": chat.id,
            "title": chat.title,
            "telegram_id": str(chat.telegram_chat_id),
            "review": review,
            "live": bool(payload.get("live_cve")),
            "priority": payload.get("mode") == PRIORITY,
            "translate_ru": chat.settings.language == "ru",
            "text": payload["text"],
            "version": record.version,
        }
        async for chat, payload, review in candidates(db, record)
    ]
    by_key = {intelligence_delivery_key(item["id"], record): item for item in options}
    if by_key:
        rows = await db.execute(
            select(
                Publication.delivery_key,
                Publication.status,
                Publication.sent_at,
                Publication.telegram_message_id,
            ).where(Publication.delivery_key.in_(by_key))
        )
        for key, status, sent_at, message_id in rows:
            if sent_at and sent_at.tzinfo is None:
                sent_at = sent_at.replace(tzinfo=UTC)
            by_key[key]["delivery"] = {
                "status": status,
                "sent_at": sent_at,
                "message_id": message_id,
            }
    return options


async def send_post(
    db,
    settings,
    vulnerability_id,
    chat_id,
    version,
    actor,
    review_only,
    draft=None,
    scheduled_at=None,
):
    from app.services.publisher import deliver_publication

    record = await db.scalar(
        select(Vulnerability).where(Vulnerability.id == vulnerability_id).with_for_update()
    )
    if not record:
        raise not_found("Vulnerability")
    if record.version != version:
        raise conflict("STALE_POST", "Карточка изменилась. Откройте её заново.")
    chat = await get_chat(db, chat_id, for_update=True)
    await assert_chat_can_receive(db, chat)
    key = intelligence_delivery_key(chat_id, record)
    previous = await db.scalar(select(Publication).where(Publication.delivery_key == key))
    if previous:
        return {"status": previous.status, "duplicate": True}
    if review_only and (
        chat.settings.publication_mode in DIRECT
        or (
            chat.settings.publication_mode == "AUTOMATIC"
            and record.cve
            and cvss_severity(record.cve.cvss_score) is not None
        )
    ):
        raise conflict("CHAT_CHANGED", "Изменился режим чата. Откройте предпросмотр заново.")
    if scheduled_at:
        if scheduled_at <= utcnow():
            raise conflict("INVALID_TIME", "Выберите время в будущем.")
        if chat.settings.publication_mode not in DIRECT and (
            chat.settings.publication_mode != "AUTOMATIC"
            or not record.cve
            or cvss_severity(record.cve.cvss_score) is None
        ):
            raise conflict("REVIEW_REQUIRED", "Для этого поста требуется согласование.")
    if not settings.telegram_bot_token:
        raise conflict("BOT_MISSING", "Не настроен токен бота Telegram.")
    queued = await enqueue_vulnerability_notifications(
        db, record, target=chat_id, actor=actor, draft=draft
    )
    if queued:
        if scheduled_at:
            queued[0].next_attempt_at = scheduled_at.astimezone(UTC)
            queued[0].payload = {**queued[0].payload, "scheduled_at": scheduled_at.isoformat()}
            await db.commit()
            return {"status": "SCHEDULED", "scheduled_at": scheduled_at}
        publication_id = queued[0].id
        await db.commit()
        result = await deliver_publication(db, settings, publication_id)
        return {"status": result.status}
    status = await db.scalar(
        select(ModerationItem.status).where(
            ModerationItem.chat_id == chat_id,
            ModerationItem.vulnerability_id == record.id,
            ModerationItem.vulnerability_revision == version,
            ModerationItem.kind == ALERT_KIND,
        )
    )
    if status:
        await db.commit()
        return {"status": "REVIEW" if status == "PENDING" else status}
    raise conflict("CHAT_FILTER", "Запись не соответствует фильтрам чата.")
