from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.errors import conflict, not_found
from app.models.auth import AuthSession, Role, User
from app.models.base import utcnow
from app.schemas.users import ManagedUserOut, UserListResponse
from app.services.audit import add_audit
from app.services.registration import ensure_read_only_role


def managed_user_to_out(user: User) -> ManagedUserOut:
    return ManagedUserOut(
        id=user.id,
        email=user.email,
        roles=sorted(role.code for role in user.roles),
        permissions=sorted(
            {permission.code for role in user.roles for permission in role.permissions}
        ),
        mfa_enabled=bool(user.mfa and user.mfa.enabled),
        is_active=user.is_active,
        resource_version=user.version,
        created_at=user.created_at,
        updated_at=user.updated_at,
    )


def _user_query():
    return select(User).options(
        selectinload(User.roles).selectinload(Role.permissions),
        selectinload(User.mfa),
    )


async def get_managed_user(db: AsyncSession, user_id: UUID, *, for_update: bool = False) -> User:
    query = _user_query().where(User.id == user_id)
    if for_update:
        query = query.with_for_update()
    result = await db.execute(query)
    user = result.scalar_one_or_none()
    if user is None:
        raise not_found("User")
    return user


async def list_users(
    db: AsyncSession,
    *,
    query_text: str | None,
    limit: int,
    offset: int,
) -> UserListResponse:
    filters = []
    if query_text and query_text.strip():
        filters.append(User.email.icontains(query_text.strip(), autoescape=True))
    result = await db.execute(
        _user_query().where(*filters).order_by(User.created_at, User.id).limit(limit).offset(offset)
    )
    users = result.scalars().unique().all()
    total = await db.scalar(select(func.count(User.id)).where(*filters)) or 0
    return UserListResponse(
        items=[managed_user_to_out(user) for user in users],
        total=total,
        limit=limit,
        offset=offset,
    )


async def update_user_role(
    db: AsyncSession,
    user_id: UUID,
    *,
    role_code: str,
    expected_version: int,
    actor_user_id: UUID,
    reason: str,
) -> User:
    user = await get_managed_user(db, user_id, for_update=True)
    if user.id == actor_user_id:
        raise conflict(
            "SELF_ROLE_CHANGE_NOT_ALLOWED",
            "Ask another administrator to change your role",
        )
    if user.version != expected_version:
        raise conflict("VERSION_CONFLICT", "The user was changed by another administrator")

    before_roles = sorted(role.code for role in user.roles)
    if before_roles == [role_code]:
        raise conflict("ROLE_UNCHANGED", f"The user already has role {role_code}")

    if "ADMIN" in before_roles and role_code != "ADMIN" and user.is_active:
        active_admins = await db.scalar(
            select(func.count(User.id))
            .join(User.roles)
            .where(Role.code == "ADMIN", User.is_active.is_(True))
        )
        if (active_admins or 0) <= 1:
            raise conflict(
                "LAST_ADMIN_REQUIRED",
                "The last active administrator cannot be demoted",
            )

    if role_code == "READ_ONLY":
        role = await ensure_read_only_role(db)
    else:
        role = await db.scalar(select(Role).where(Role.code == role_code))
        if role is None:
            raise conflict("ROLE_NOT_FOUND", f"Role {role_code} is not configured")

    before = {"roles": before_roles, "resource_version": user.version}
    user.roles = [role]
    user.version += 1
    revoked_at = utcnow()
    await db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=revoked_at)
    )
    await add_audit(
        db,
        actor_user_id=actor_user_id,
        action="auth.user.role_update",
        target_type="user",
        target_id=str(user.id),
        before=before,
        after={"roles": [role_code], "resource_version": user.version},
        reason=reason,
    )
    await db.commit()
    return await get_managed_user(db, user.id)
