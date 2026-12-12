from dataclasses import dataclass
from datetime import timedelta

import pyotp
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import Settings
from app.core.errors import AppError, conflict, unauthorized
from app.core.security import (
    SecretBox,
    generate_recovery_codes,
    generate_token,
    hash_recovery_code,
    hash_token,
    normalize_email,
    verify_password,
)
from app.models.auth import AuthSession, MFACredential, Role, User
from app.models.base import utcnow
from app.schemas.auth import UserOut


def user_to_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        email=user.email,
        roles=sorted(role.code for role in user.roles),
        permissions=sorted(
            permission.code for role in user.roles for permission in role.permissions
        ),
        mfa_enabled=bool(user.mfa and user.mfa.enabled),
    )


@dataclass
class AuthContext:
    user: User
    session: AuthSession

    @property
    def permissions(self) -> set[str]:
        return {permission.code for role in self.user.roles for permission in role.permissions}

    def user_out(self) -> UserOut:
        return user_to_out(self.user)


@dataclass
class SessionTokens:
    raw_token: str
    csrf_token: str
    mfa_required: bool
    mfa_setup_required: bool = False


def _as_aware(value):
    return value.replace(tzinfo=utcnow().tzinfo) if value.tzinfo is None else value


async def load_user(db: AsyncSession, user_id) -> User:
    result = await db.execute(
        select(User)
        .where(User.id == user_id)
        .options(selectinload(User.roles).selectinload(Role.permissions), selectinload(User.mfa))
    )
    return result.scalar_one()


async def create_session(
    db: AsyncSession,
    settings: Settings,
    user: User,
    *,
    mfa_verified: bool,
    mfa_setup_required: bool = False,
    user_agent: str | None,
    ip_address: str | None,
) -> SessionTokens:
    raw_token = generate_token()
    csrf_token = generate_token()
    ttl = (
        timedelta(hours=settings.session_ttl_hours)
        if mfa_verified
        else timedelta(minutes=settings.pre_mfa_session_ttl_minutes)
    )
    session = AuthSession(
        token_hash=hash_token(raw_token),
        csrf_hash=hash_token(csrf_token),
        user_id=user.id,
        mfa_verified=mfa_verified,
        expires_at=utcnow() + ttl,
        user_agent=user_agent[:512] if user_agent else None,
        ip_address=ip_address,
        created_at=utcnow(),
    )
    db.add(session)
    await db.commit()
    return SessionTokens(raw_token, csrf_token, not mfa_verified, mfa_setup_required)


async def login(
    db: AsyncSession,
    settings: Settings,
    email: str,
    password: str,
    user_agent: str | None,
    ip_address: str | None,
) -> tuple[User, SessionTokens]:
    result = await db.execute(
        select(User)
        .where(User.email == normalize_email(email))
        .options(selectinload(User.roles).selectinload(Role.permissions), selectinload(User.mfa))
    )
    user = result.scalar_one_or_none()
    if user is None or not user.is_active or not verify_password(user.password_hash, password):
        raise unauthorized("Invalid email or password")
    mfa_enabled = bool(user.mfa and user.mfa.enabled)
    admin_requires_mfa = any(role.code == "ADMIN" for role in user.roles)
    enrollment_required = user.mfa is not None and not mfa_enabled
    mfa_required = mfa_enabled or admin_requires_mfa or enrollment_required
    tokens = await create_session(
        db,
        settings,
        user,
        mfa_verified=not mfa_required,
        mfa_setup_required=enrollment_required,
        user_agent=user_agent,
        ip_address=ip_address,
    )
    return user, tokens


async def get_session_context(
    db: AsyncSession,
    raw_token: str | None,
    *,
    allow_partial: bool = False,
) -> AuthContext:
    if not raw_token:
        raise unauthorized()
    result = await db.execute(
        select(AuthSession).where(AuthSession.token_hash == hash_token(raw_token))
    )
    session = result.scalar_one_or_none()
    now = utcnow()
    if (
        session is None
        or session.revoked_at is not None
        or _as_aware(session.expires_at) <= now
        or (not allow_partial and not session.mfa_verified)
    ):
        raise unauthorized()
    user = await load_user(db, session.user_id)
    if not user.is_active:
        raise unauthorized()
    return AuthContext(user=user, session=session)


def validate_csrf(context: AuthContext, csrf_token: str | None) -> None:
    if not csrf_token or hash_token(csrf_token) != context.session.csrf_hash:
        raise AppError(403, "CSRF_FAILED", "Forbidden", "CSRF token is missing or invalid")


def verify_mfa_code(
    credential: MFACredential, secret_box: SecretBox, code: str
) -> tuple[bool, int | None, str | None]:
    normalized = code.strip()
    if credential.secret_ciphertext and normalized.isdigit():
        secret = secret_box.decrypt(credential.secret_ciphertext)
        totp = pyotp.TOTP(secret)
        current_counter = int(utcnow().timestamp() // totp.interval)
        for counter in (current_counter, current_counter - 1, current_counter + 1):
            candidate = totp.at(counter * totp.interval)
            if secrets_compare(candidate, normalized):
                if (
                    credential.last_totp_counter is not None
                    and counter <= credential.last_totp_counter
                ):
                    return False, None, None
                return True, counter, None
    recovery_hash = hash_recovery_code(normalized)
    for candidate in credential.recovery_code_hashes or []:
        if secrets_compare(candidate, recovery_hash):
            return True, None, recovery_hash
    return False, None, None


def secrets_compare(left: str, right: str) -> bool:
    import hmac

    return hmac.compare_digest(left, right)


async def complete_session(
    db: AsyncSession, settings: Settings, context: AuthContext
) -> SessionTokens:
    raw_token = generate_token()
    csrf_token = generate_token()
    context.session.token_hash = hash_token(raw_token)
    context.session.csrf_hash = hash_token(csrf_token)
    context.session.mfa_verified = True
    context.session.expires_at = utcnow() + timedelta(hours=settings.session_ttl_hours)
    await db.commit()
    return SessionTokens(raw_token, csrf_token, False)


async def verify_mfa(
    db: AsyncSession,
    settings: Settings,
    context: AuthContext,
    code: str,
) -> SessionTokens:
    credential = context.user.mfa
    if credential is None or not credential.enabled:
        raise conflict("MFA_NOT_ENABLED", "MFA is not enabled for this user")
    valid, counter, used_recovery = verify_mfa_code(
        credential, SecretBox(settings.secret_key), code
    )
    if not valid:
        raise unauthorized("Invalid or already used MFA code")
    if counter is not None:
        credential.last_totp_counter = counter
    if used_recovery:
        credential.recovery_code_hashes = [
            value for value in credential.recovery_code_hashes if value != used_recovery
        ]
    return await complete_session(db, settings, context)


async def rotate_csrf(db: AsyncSession, context: AuthContext) -> str:
    token = generate_token()
    context.session.csrf_hash = hash_token(token)
    await db.commit()
    return token


async def logout(db: AsyncSession, context: AuthContext) -> None:
    context.session.revoked_at = utcnow()
    await db.commit()


async def enroll_mfa(db: AsyncSession, settings: Settings, context: AuthContext) -> tuple[str, str]:
    credential = context.user.mfa
    if credential and credential.enabled:
        raise conflict("MFA_ALREADY_ENABLED", "MFA is already enabled")
    secret = pyotp.random_base32()
    encrypted = SecretBox(settings.secret_key).encrypt(secret)
    if credential is None:
        credential = MFACredential(user_id=context.user.id, enabled=False)
        db.add(credential)
    credential.pending_secret_ciphertext = encrypted
    await db.commit()
    url = pyotp.TOTP(secret).provisioning_uri(
        name=context.user.email, issuer_name="MailSec Intelligence"
    )
    return secret, url


async def confirm_mfa(
    db: AsyncSession, settings: Settings, context: AuthContext, code: str
) -> list[str]:
    credential = context.user.mfa
    if credential is None or not credential.pending_secret_ciphertext:
        raise conflict("MFA_ENROLLMENT_NOT_STARTED", "MFA enrollment has not started")
    secret = SecretBox(settings.secret_key).decrypt(credential.pending_secret_ciphertext)
    if not pyotp.TOTP(secret).verify(code, valid_window=1):
        raise unauthorized("Invalid MFA code")
    recovery_codes = generate_recovery_codes()
    credential.secret_ciphertext = credential.pending_secret_ciphertext
    credential.pending_secret_ciphertext = None
    credential.enabled = True
    credential.recovery_code_hashes = [hash_recovery_code(value) for value in recovery_codes]
    credential.last_totp_counter = None
    await db.commit()
    return recovery_codes


async def reset_mfa(
    db: AsyncSession,
    settings: Settings,
    context: AuthContext,
    *,
    password: str,
    reason: str,
) -> tuple[str, str]:
    from app.services.audit import add_audit

    credential = context.user.mfa
    if credential is None or not credential.enabled:
        raise conflict("MFA_NOT_ENABLED", "MFA is not enabled")
    if not verify_password(context.user.password_hash, password):
        raise unauthorized("Invalid password")
    credential.enabled = False
    credential.secret_ciphertext = None
    credential.pending_secret_ciphertext = None
    credential.recovery_code_hashes = []
    credential.last_totp_counter = None
    await db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == context.user.id, AuthSession.id != context.session.id)
        .values(revoked_at=utcnow())
    )
    context.session.mfa_verified = False
    context.session.expires_at = utcnow() + timedelta(minutes=settings.pre_mfa_session_ttl_minutes)
    await add_audit(
        db,
        actor_user_id=context.user.id,
        action="auth.mfa.reset",
        target_type="user",
        target_id=str(context.user.id),
        before={"mfa_enabled": True},
        after={"mfa_enabled": False, "other_sessions_revoked": True},
        reason=reason,
    )
    await db.commit()
    return await enroll_mfa(db, settings, context)


async def disable_mfa(
    db: AsyncSession,
    settings: Settings,
    context: AuthContext,
    password: str,
    code: str,
) -> None:
    credential = context.user.mfa
    if credential is None or not credential.enabled:
        raise conflict("MFA_NOT_ENABLED", "MFA is not enabled")
    if any(role.code == "ADMIN" for role in context.user.roles):
        raise AppError(
            403,
            "MFA_REQUIRED_FOR_ADMIN",
            "MFA is mandatory",
            "Platform administrators cannot disable MFA",
        )
    if not verify_password(context.user.password_hash, password):
        raise unauthorized("Invalid password")
    valid, _, _ = verify_mfa_code(credential, SecretBox(settings.secret_key), code)
    if not valid:
        raise unauthorized("Invalid or already used MFA code")
    credential.enabled = False
    credential.secret_ciphertext = None
    credential.pending_secret_ciphertext = None
    credential.recovery_code_hashes = []
    credential.last_totp_counter = None
    await db.commit()
