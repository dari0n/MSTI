"""Join a previously independent advisory to its assigned CVE in the ingest transaction."""

from sqlalchemy import select, update

from app.models import ModerationItem, Publication
from app.models.intelligence import (
    AffectedProduct,
    Favorite,
    VulnerabilitySnapshot,
    VulnerabilitySource,
    VulnerabilityTag,
)


async def merge(db, old, target):
    offset = target.version
    for model in (Favorite, VulnerabilityTag):
        for row in await db.scalars(select(model).where(model.vulnerability_id == old.id)):
            keys = {c.name: getattr(row, c.name) for c in model.__table__.primary_key}
            keys["vulnerability_id"] = target.id
            if await db.get(model, keys):
                await db.delete(row)
            else:
                row.vulnerability_id = target.id
                if model is Favorite:
                    row.seen_version = offset
    await db.flush()
    for row in await db.scalars(
        select(ModerationItem).where(ModerationItem.vulnerability_id == old.id)
    ):
        row.vulnerability_id = target.id
        row.vulnerability_revision += offset
        row.payload = {
            **row.payload,
            "vulnerability_id": str(target.id),
            "revision": row.vulnerability_revision,
        }
        if row.status == "PENDING":
            row.status = "ARCHIVED"
    for post in await db.scalars(
        select(Publication).where(
            Publication.payload["vulnerability_id"].as_string() == str(old.id)
        )
    ):
        post.payload = {**post.payload, "vulnerability_id": str(target.id)}
        if post.status in ("PENDING", "RETRY_SCHEDULED"):
            post.status = "BLOCKED"
            post.last_error = "Advisory merged into CVE"
    await db.execute(
        update(VulnerabilitySnapshot)
        .where(VulnerabilitySnapshot.vulnerability_id == old.id)
        .values(vulnerability_id=target.id, revision=VulnerabilitySnapshot.revision + offset)
    )
    for model in (VulnerabilitySource, AffectedProduct):
        await db.execute(
            update(model).where(model.vulnerability_id == old.id).values(vulnerability_id=target.id)
        )
    target.version += old.version
    target.first_seen_at = min(
        old.first_seen_at, target.first_seen_at, key=lambda d: d.replace(tzinfo=None)
    )
    target.categories = sorted(set(old.categories + target.categories))
    await db.delete(old)
    await db.flush()
