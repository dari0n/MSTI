from collections.abc import AsyncIterator, Callable
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import forbidden
from app.services.auth import AuthContext, get_session_context, validate_csrf

SESSION_COOKIE = "mailsec_session"


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.sessionmaker() as session:
        yield session


DB = Annotated[AsyncSession, Depends(get_db)]


async def get_current_auth(request: Request, db: DB) -> AuthContext:
    return await get_session_context(db, request.cookies.get(SESSION_COOKIE))


async def get_partial_auth(request: Request, db: DB) -> AuthContext:
    return await get_session_context(db, request.cookies.get(SESSION_COOKIE), allow_partial=True)


CurrentAuth = Annotated[AuthContext, Depends(get_current_auth)]
PartialAuth = Annotated[AuthContext, Depends(get_partial_auth)]


def enforce_csrf(request: Request, context: AuthContext) -> None:
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        validate_csrf(context, request.headers.get("X-CSRF-Token"))


def require_permission(permission: str) -> Callable:
    async def dependency(request: Request, context: CurrentAuth) -> AuthContext:
        enforce_csrf(request, context)
        if permission not in context.permissions:
            raise forbidden(f"Required permission: {permission}")
        return context

    return dependency


def parse_if_match(value: str | None) -> int:
    if not value:
        from app.core.errors import AppError

        raise AppError(
            428, "PRECONDITION_REQUIRED", "Precondition required", "If-Match header is required"
        )
    normalized = value.strip().removeprefix("W/").strip('"')
    try:
        return int(normalized.rsplit("-", 1)[-1])
    except ValueError as exc:
        from app.core.errors import AppError

        raise AppError(
            400, "INVALID_ETAG", "Invalid ETag", "If-Match must contain a resource version"
        ) from exc
