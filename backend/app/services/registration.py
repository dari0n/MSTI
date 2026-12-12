from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import Settings
from app.core.errors import AppError, conflict
from app.core.permissions import READ_ONLY_PERMISSIONS
from app.core.security import hash_password, normalize_email
from app.models.auth import MFACredential, Permission, Role, User
from app.services.audit import add_audit
from app.services.auth import SessionTokens, create_session


async def ensure_read_only_role(db: AsyncSession) -> Role:
    result = await db.execute(
        select(Role).where(Role.code == "READ_ONLY").options(selectinload(Role.permissions))
    )
    role = result.scalar_one_or_none()
    if role is not None:
        return role

    permissions = {}
    for code in READ_ONLY_PERMISSIONS:
        permission = await db.scalar(select(Permission).where(Permission.code == code))
        if permission is None:
            permission = Permission(code=code, description=code)
            db.add(permission)
        permissions[code] = permission
    role = Role(code="READ_ONLY", name="Read only", permissions=list(permissions.values()))
    db.add(role)
    return role


async def register_user(
    db: AsyncSession,
    settings: Settings,
    email: str,
    password: str,
    user_agent: str | None,
    ip_address: str | None,
) -> tuple[User, SessionTokens]:
    if not settings.registration_enabled:
        raise AppError(
            403,
            "REGISTRATION_DISABLED",
            "Registration is disabled",
            "Contact an administrator to obtain an account",
        )

    normalized_email = normalize_email(email)
    role = await ensure_read_only_role(db)
    user = User(
        email=normalized_email,
        password_hash=hash_password(password),
        is_active=True,
        roles=[role],
        mfa=MFACredential(enabled=False, recovery_code_hashes=[]),
    )
    db.add(user)
    try:
        await db.flush()
        await add_audit(
            db,
            actor_user_id=None,
            actor_type="ANONYMOUS",
            action="auth.user.register",
            target_type="user",
            target_id=str(user.id),
            after={"email": normalized_email, "roles": ["READ_ONLY"], "mfa_required": True},
        )
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise conflict("USER_ALREADY_EXISTS", "A user with this email already exists") from exc

    tokens = await create_session(
        db,
        settings,
        user,
        mfa_verified=False,
        mfa_setup_required=True,
        user_agent=user_agent,
        ip_address=ip_address,
    )
    return user, tokens
