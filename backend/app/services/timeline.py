"""Compare consecutive observations of the same source item, never different vendors."""

from datetime import UTC
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.connectors.builtin import CONNECTORS, ConnectorError
from app.core.errors import not_found
from app.models.intelligence import Favorite, Vulnerability, VulnerabilitySnapshot
from app.services.version_ranges import normalize_range

BOUNDS = {
    "introduced": "с",
    "start_including": "≥",
    "start_excluding": ">",
    "end_including": "≤",
    "end_excluding": "<",
    "last_affected": "по",
    "fixed": "исправлено в",
}


def capture(record):
    products, versions, patches = set(), set(), set()
    for product in record.products:
        conditions = product.get("conditions") or {}
        fields = [product.get(k) for k in ("vendor", "product", "cpe23")]
        fields.append(conditions.get("package_name"))
        name = " · ".join(str(v) for v in fields if v) or "Без названия"
        products.add(name)
        if product.get("patch_status") == "PATCH_AVAILABLE":
            patches.add(name + " · доступно исправление")
        if conditions.get("first_patched_version"):
            patches.add(f"{name} · {conditions['first_patched_version']}")
        if conditions.get("fix_state"):
            patches.add(f"{name} · {conditions['fix_state']}")
        if conditions.get("vulnerable_version_range"):
            versions.add(f"{name} · {conditions['vulnerable_version_range']}")
        for spec in product.get("version_ranges") or []:
            r = normalize_range(spec)
            if not r:
                continue
            parts = [name, r["version_scheme"], r["status"]]
            parts.extend(f"{label} {r[key]}" for key, label in BOUNDS.items() if r[key])
            if r["all_versions"]:
                parts.append("все версии")
            for key, label in (("exact_versions", "точно"), ("excluded_versions", "кроме")):
                if r[key]:
                    parts.append(label + " " + ", ".join(sorted(r[key])))
            versions.add(" · ".join(parts))
            if r["fixed"]:
                patches.add(f"{name} · {r['fixed']}")
    return {
        "score": str(record.cvss_score) if record.cvss_score is not None else None,
        "scale": record.cvss_version,
        "vector": record.cvss_vector,
        "status": record.cve_status,
        "products": sorted(products),
        "versions": sorted(versions),
        "patches": sorted(patches),
    }


def facts(snapshot):
    data = snapshot.snapshot_json
    values = data.get("facts")
    if values is None:
        kind = data.get("source_type")
        try:
            connector = CONNECTORS[kind]
            if kind == "RSS_ATOM":
                values = {}
            elif kind == "OSV":
                values = capture(connector.normalize(data["raw"], data["external_id"]))
            else:
                values = capture(connector.normalize(data["raw"]))
        except (
            KeyError,
            ValueError,
            TypeError,
            AttributeError,
            IndexError,
            ConnectorError,
            OverflowError,
        ):
            values = None
    return {
        "title": data.get("title"),
        "summary": data.get("summary"),
        **(values or {}),
    }, values is None


def diff(before, after):
    changes = []
    for key in after:
        if before is not None and key not in before:
            continue
        old = before.get(key) if before else None
        new = after[key]
        if old == new:
            continue
        if isinstance(new, list):
            removed = sorted(set(old or []) - set(new))
            added = sorted(set(new) - set(old or []))
        else:
            removed = [str(old)] if old else []
            added = [str(new)] if new else []
        if removed or added:
            changes.append(
                {
                    "field": key,
                    "removed": [s[:4000] for s in removed[:50]],
                    "added": [s[:4000] for s in added[:50]],
                    "truncated": max(len(removed), len(added)) > 50
                    or any(len(s) > 4000 for s in removed + added),
                }
            )
    return changes


async def get_timeline(db: AsyncSession, key: UUID, user_id: UUID, offset: int, limit: int):
    version = await db.scalar(select(Vulnerability.version).where(Vulnerability.id == key))
    if version is None:
        raise not_found("Vulnerability")
    saved = await db.get(Favorite, (user_id, key))
    snap = VulnerabilitySnapshot
    prior = aliased(snap)
    # Compute the predecessor before slicing the page. Legacy rows have no known revision.
    order = (snap.revision.asc().nulls_first(), snap.created_at, snap.id)
    window = (
        select(
            snap.id,
            func.lag(snap.id)
            .over(partition_by=snap.source_item_id, order_by=order)
            .label("previous_id"),
            func.row_number().over(order_by=order).label("seq"),
        )
        .where(snap.vulnerability_id == key)
        .subquery()
    )
    result = await db.execute(
        select(snap, prior)
        .select_from(window)
        .join(snap, snap.id == window.c.id)
        .outerjoin(prior, prior.id == window.c.previous_id)
        .order_by(window.c.seq.desc())
        .offset(offset)
        .limit(limit + 1)
    )
    rows = result.all()
    items = []
    for current, previous in rows[:limit]:
        after, partial = facts(current)
        before, old_partial = facts(previous) if previous else (None, False)
        data = current.snapshot_json
        when = current.created_at
        items.append(
            {
                "id": current.id,
                "source": data.get("source_type"),
                "external_id": data.get("external_id"),
                "at": when if when.tzinfo else when.replace(tzinfo=UTC),
                "revision": current.revision,
                "first": previous is None,
                "legacy": current.revision is None or bool(previous and previous.revision is None),
                "partial": partial or old_partial,
                "unseen": bool(
                    saved and current.revision and current.revision > saved.seen_version
                ),
                "changes": diff(before, after),
            }
        )
    return {
        "items": items,
        "more": len(rows) > limit,
        "version": version,
        "seen_version": saved.seen_version if saved else None,
    }
