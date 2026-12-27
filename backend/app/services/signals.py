"""Local comparison of imported reports with indexed public advisories."""

import re
from collections import defaultdict
from typing import Literal
from uuid import uuid4

from sqlalchemy import or_, select

from app.connectors.stix import PRODUCTS
from app.models.intelligence import AffectedProduct, AffectedVersionRange, CVERecord, Vulnerability
from app.models.telegram import Publication, TelegramChat, TelegramChatSettings

Decision = Literal["unknown", "investigate", "confirmed", "exploited", "patched", "refuted"]
ALERT = "SIGNAL_NOTICE"
VERSION = re.compile(r"(?<![\w.])v?(\d+(?:\.\d+){1,4})(?!\w)", re.I)
TERM = re.compile(r"[^\W\d_]{5,}")
STOP = set(
    "vulnerability security microsoft exchange server outlook postfix zimbra "
    "roundcube dovecot affected versions before version remote allows "
    "уязвимость версия версии".split()
)


def features(text):
    text = text.lower()
    products = {k for k, p in PRODUCTS.items() if re.search(p, text, re.I)}
    return products, set(VERSION.findall(text)), set(TERM.findall(text)) - STOP


def suggestions(data, pool):
    _, versions, terms = features(data["name"] + " " + data["description"])
    ranked = []
    for cve, products, other_versions, other_terms in pool:
        common = set(data["products"]) & products
        if not common:
            continue
        overlap = versions & other_versions
        words = terms & other_terms
        if (versions and other_versions and not overlap) or (not overlap and len(words) < 2):
            continue
        ranked.append(
            (
                bool(overlap),
                len(words),
                cve,
                dict(
                    id=cve,
                    products=sorted(common),
                    versions=sorted(overlap)[:3],
                    terms=sorted(words)[:4],
                ),
            )
        )
    return [entry[-1] for entry in sorted(ranked, reverse=True)[:3]]


async def candidates(db, rows):
    if not any(not row.data["cves"] and row.data["products"] for row in rows):
        return []
    records = await db.execute(
        select(CVERecord.cve_id, Vulnerability.title, Vulnerability.canonical_summary)
        .join(Vulnerability, Vulnerability.id == CVERecord.vulnerability_id)
        .order_by(Vulnerability.first_seen_at.desc(), CVERecord.cve_id)
        .limit(500)
    )
    return [(cve, *features(title + " " + summary[:3000])) for cve, title, summary in records]


async def fixes(db, ids):
    result = defaultdict(list)
    if ids:
        records = await db.execute(
            select(CVERecord.cve_id, AffectedProduct.product, AffectedVersionRange.fixed)
            .join(AffectedProduct, AffectedProduct.vulnerability_id == CVERecord.vulnerability_id)
            .outerjoin(
                AffectedVersionRange, AffectedVersionRange.affected_product_id == AffectedProduct.id
            )
            .where(
                CVERecord.cve_id.in_(ids),
                or_(
                    AffectedProduct.patch_status == "PATCH_AVAILABLE",
                    AffectedVersionRange.fixed.is_not(None),
                ),
            )
            .distinct()
            .order_by(CVERecord.cve_id, AffectedProduct.product, AffectedVersionRange.fixed)
        )
        for cve, product, fixed in records:
            result[cve].append(dict(product=product, fixed=fixed))
    return result


async def notify(db, message):
    """Only fixed text and aggregate counts can leave the restricted inbox."""
    chats = await db.scalars(
        select(TelegramChat.id)
        .join(TelegramChatSettings)
        .where(
            TelegramChat.enabled.is_(True),
            TelegramChat.removed_at.is_(None),
            TelegramChatSettings.publication_mode == "AUTOMATIC",
            TelegramChatSettings.signal_alerts.is_(True),
        )
    )
    for chat_id in chats:
        db.add(
            Publication(
                chat_id=chat_id,
                kind=ALERT,
                delivery_key=f"signals:{uuid4()}",
                payload={"text": "MSTI · Ранние сигналы\n" + message},
                publication_reason="Signal queue notification",
            )
        )
