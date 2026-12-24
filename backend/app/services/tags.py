from collections import defaultdict

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from app.core.errors import AppError, conflict, not_found
from app.models.intelligence import Vulnerability
from app.models.intelligence import VulnerabilityTag as Tag
from app.services.audit import add_audit
from app.services.tag_rules_v1 import clean, product_label


def normalize(value):
    label = clean(value)
    if not label:
        raise AppError(422, "INVALID_TAG", "Укажите тег до 120 символов с буквами или цифрами")
    return label


async def sync_products(db, vid, sid, products):
    origin = str(sid)
    await db.execute(delete(Tag).where(Tag.vulnerability_id == vid, Tag.origin == origin))
    seen = set()
    for product in products:
        label = product_label(
            product.get("product"),
            product.get("cpe23"),
            product.get("conditions") or {},
            {
                str(r.get("status") or "AFFECTED").upper()
                for r in product.get("version_ranges") or []
            },
        )
        if label and label.casefold() not in seen:
            seen.add(label.casefold())
            db.add(Tag(vulnerability_id=vid, origin=origin, key=label.casefold(), label=label))


async def tags_for(db, ids):
    grouped = defaultdict(dict)
    if ids:
        rows = await db.scalars(
            select(Tag).where(Tag.vulnerability_id.in_(ids)).order_by(Tag.key, Tag.origin)
        )
        for row in rows:
            tag = grouped[row.vulnerability_id].setdefault(
                row.key, dict(label=row.label, key=row.key, manual=False, product=False)
            )
            if row.origin == "manual":
                tag.update(manual=True, label=row.label)
            else:
                tag.update(product=True)
    return {k: list(v.values()) for k, v in grouped.items()}


async def catalog(db, q):
    count = func.count(func.distinct(Tag.vulnerability_id))
    query = select(Tag.key, func.min(Tag.label), count)
    if q.strip():
        query = query.where(Tag.key.contains(normalize(q).casefold(), autoescape=True))
    rows = await db.execute(query.group_by(Tag.key).order_by(count.desc(), Tag.key).limit(40))
    return [dict(key=k, label=label, count=n) for k, label, n in rows]


async def edit_tag(db, user_id, vid, value, remove):
    label = normalize(value)
    key = label.casefold()
    if not await db.scalar(
        select(Vulnerability.id).where(Vulnerability.id == vid).with_for_update()
    ):
        raise not_found("Vulnerability")
    row = await db.get(Tag, (vid, "manual", key))
    if remove and row:
        await db.delete(row)
    elif not remove and not row:
        db.add(Tag(vulnerability_id=vid, origin="manual", key=key, label=label))
    else:
        return (await tags_for(db, [vid])).get(vid, [])
    try:
        await add_audit(
            db,
            actor_user_id=user_id,
            action="tag.remove" if remove else "tag.add",
            target_type="vulnerability",
            target_id=str(vid),
            before={"tag": row.label} if remove else None,
            after=None if remove else {"tag": label},
        )
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise conflict("TAG_CONFLICT", "Теги изменились. Обновите карточку.") from exc
    return (await tags_for(db, [vid])).get(vid, [])
