import argparse
import asyncio
import getpass
import os
import sys

import pyotp
from sqlalchemy import select

from app.core.config import get_settings
from app.core.database import build_engine, build_sessionmaker
from app.core.permissions import ALL_PERMISSIONS
from app.core.security import SecretBox, hash_password, hash_recovery_code, normalize_email
from app.models.auth import MFACredential, Permission, Role, TelegramUserLink, User


async def seed_admin(db, settings, email: str, password: str):
    email = normalize_email(email)
    existing = await db.scalar(select(User).where(User.email == email))
    if existing:
        raise RuntimeError(f"User already exists: {email}")
    permissions = {}
    for code in ALL_PERMISSIONS:
        permission = await db.scalar(select(Permission).where(Permission.code == code))
        if permission is None:
            permission = Permission(code=code, description=code)
            db.add(permission)
        permissions[code] = permission
    role = await db.scalar(select(Role).where(Role.code == "ADMIN"))
    if role is None:
        role = Role(code="ADMIN", name="Platform administrator")
        role.permissions = list(permissions.values())
        db.add(role)
    user = User(email=email, password_hash=hash_password(password), is_active=True, roles=[role])
    secret = pyotp.random_base32()
    from app.core.security import generate_recovery_codes

    recovery_codes = generate_recovery_codes()
    user.mfa = MFACredential(
        enabled=True,
        secret_ciphertext=SecretBox(settings.secret_key).encrypt(secret),
        recovery_code_hashes=[hash_recovery_code(code) for code in recovery_codes],
    )
    db.add(user)
    await db.commit()
    return user, secret, recovery_codes


async def run() -> None:
    parser = argparse.ArgumentParser(description="MailSec administration CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)
    bootstrap = subparsers.add_parser(
        "bootstrap-admin", help="Create the first MFA-enabled administrator"
    )
    bootstrap.add_argument("--email", required=True)
    link = subparsers.add_parser(
        "link-telegram-user", help="Link a Telegram user to a platform account"
    )
    link.add_argument("--email", required=True)
    link.add_argument("--telegram-user-id", type=int, required=True)
    args = parser.parse_args()

    settings = get_settings()
    engine = build_engine(settings)
    sessionmaker = build_sessionmaker(engine)
    try:
        async with sessionmaker() as db:
            if args.command == "bootstrap-admin":
                password = os.environ.get("MAILSEC_BOOTSTRAP_PASSWORD")
                if not password:
                    password = getpass.getpass("Administrator password (minimum 12 characters): ")
                if len(password) < 12:
                    raise RuntimeError("Password must contain at least 12 characters")
                user, secret, recovery_codes = await seed_admin(db, settings, args.email, password)
                print(f"Administrator created: {user.email}")
                print(f"TOTP secret: {secret}")
                uri = pyotp.TOTP(secret).provisioning_uri(
                    name=user.email, issuer_name="MailSec Intelligence"
                )
                print(f"Provisioning URI: {uri}")
                print("Recovery codes (store securely; they will not be shown again):")
                for code in recovery_codes:
                    print(code)
            elif args.command == "link-telegram-user":
                user = await db.scalar(
                    select(User).where(User.email == normalize_email(args.email))
                )
                if user is None:
                    raise RuntimeError("User not found")
                db.add(TelegramUserLink(user_id=user.id, telegram_user_id=args.telegram_user_id))
                await db.commit()
                print("Telegram user linked")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except (RuntimeError, KeyboardInterrupt) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
