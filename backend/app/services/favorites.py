from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import conflict, not_found
from app.models.intelligence import Favorite, Vulnerability


async def set_favorite(db: AsyncSession, user_id: UUID, key: UUID, version: int | None):
    if version is None:
        await db.execute(
            delete(Favorite).where(Favorite.user_id == user_id, Favorite.vulnerability_id == key)
        )
    else:
        current = await db.scalar(
            select(Vulnerability.version).where(Vulnerability.id == key).with_for_update()
        )
        if current is None:
            raise not_found("Vulnerability")
        if current != version:
            raise conflict(
                "VERSION_CHANGED", "Запись обновилась. Обновите ленту и проверьте её снова."
            )
        entry = await db.get(Favorite, (user_id, key))
        if entry:
            entry.seen_version = version
        else:
            db.add(Favorite(user_id=user_id, vulnerability_id=key, seen_version=version))
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise conflict("FAVORITE_CHANGED", "Обновите список избранного") from exc
    return {"favorite": version is not None}
