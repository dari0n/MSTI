from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, model_validator
from sqlalchemy import delete, select

from app.core.errors import conflict, forbidden
from app.core.permissions import SOURCE_WRITE
from app.models.intelligence import Favorite, Vulnerability, VulnerabilityTag
from app.services.audit import add_audit
from app.services.tags import normalize


class Selection(BaseModel):
    id: UUID
    version: int = Field(ge=1)


class Batch(BaseModel):
    items: list[Selection] = Field(min_length=1, max_length=100)
    action: Literal["save", "unsave", "tag"]
    label: str | None = Field(default=None, max_length=120)

    @model_validator(mode="after")
    def validate_selection(self):
        if len({i.id for i in self.items}) != len(self.items):
            raise ValueError("Duplicate entries")
        if self.action == "tag" and not self.label:
            raise ValueError("Tag required")
        return self


async def apply_batch(db, context, batch: Batch):
    user = context.user.id
    if batch.action == "tag" and SOURCE_WRITE not in context.permissions:
        raise forbidden()
    expected = {i.id: i.version for i in batch.items}
    ids = list(expected)
    rows = await db.execute(
        select(Vulnerability.id, Vulnerability.version)
        .where(Vulnerability.id.in_(ids))
        .order_by(Vulnerability.id)
        .with_for_update()
    )
    if dict(rows.all()) != expected:
        raise conflict("STALE_SELECTION", "Карточки изменились. Обновите ленту и повторите выбор.")
    if batch.action == "tag":
        label = normalize(batch.label)
        key = label.casefold()
        existing = set(
            await db.scalars(
                select(VulnerabilityTag.vulnerability_id).where(
                    VulnerabilityTag.vulnerability_id.in_(ids),
                    VulnerabilityTag.origin == "manual",
                    VulnerabilityTag.key == key,
                )
            )
        )
        changed = [i for i in ids if i not in existing]
        db.add_all(
            [
                VulnerabilityTag(vulnerability_id=i, origin="manual", key=key, label=label)
                for i in changed
            ]
        )
        if changed:
            await add_audit(
                db,
                actor_user_id=user,
                action="tag.bulk_add",
                target_type="vulnerability",
                target_id="batch",
                after={"ids": [str(i) for i in changed], "tag": label},
            )
    else:
        where = (Favorite.user_id == user, Favorite.vulnerability_id.in_(ids))
        existing = set(await db.scalars(select(Favorite.vulnerability_id).where(*where)))
        if batch.action == "save":
            changed = [i for i in ids if i not in existing]
            db.add_all(
                [
                    Favorite(vulnerability_id=i, user_id=user, seen_version=expected[i])
                    for i in changed
                ]
            )
        else:
            changed = list(existing)
            await db.execute(delete(Favorite).where(*where))
    await db.commit()
    return {"changed": len(changed)}
