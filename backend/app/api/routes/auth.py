from fastapi import APIRouter, Request, Response

from app.api.deps import DB, SESSION_COOKIE, CurrentAuth, PartialAuth, enforce_csrf
from app.core.config import Settings
from app.schemas.auth import (
    LoginRequest,
    LoginResponse,
    MeResponse,
    MFAConfirmResponse,
    MFADisableRequest,
    MFAEnrollResponse,
    MFAResetRequest,
    MFAVerifyRequest,
    RegisterRequest,
    RegistrationStatus,
)
from app.services.auth import (
    complete_session,
    confirm_mfa,
    disable_mfa,
    enroll_mfa,
    login,
    logout,
    reset_mfa,
    rotate_csrf,
    user_to_out,
    verify_mfa,
)
from app.services.registration import register_user

router = APIRouter(prefix="/auth", tags=["Auth"])


def get_request_settings(request: Request) -> Settings:
    return request.app.state.settings


def set_session_cookie(response: Response, settings: Settings, raw_token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        raw_token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="strict",
        path="/",
    )


@router.get("/registration", response_model=RegistrationStatus)
async def registration_status_route(request: Request):
    return RegistrationStatus(enabled=get_request_settings(request).registration_enabled)


@router.post("/register", response_model=LoginResponse)
async def register_route(payload: RegisterRequest, request: Request, response: Response, db: DB):
    settings = get_request_settings(request)
    user, tokens = await register_user(
        db,
        settings,
        str(payload.email),
        payload.password,
        request.headers.get("User-Agent"),
        request.client.host if request.client else None,
    )
    set_session_cookie(response, settings, tokens.raw_token)
    return LoginResponse(
        mfa_required=tokens.mfa_required,
        mfa_setup_required=tokens.mfa_setup_required,
        csrf_token=tokens.csrf_token,
        user=None if tokens.mfa_required else user_to_out(user),
    )


@router.post("/login", response_model=LoginResponse)
async def login_route(payload: LoginRequest, request: Request, response: Response, db: DB):
    settings = get_request_settings(request)
    user, tokens = await login(
        db,
        settings,
        str(payload.email),
        payload.password,
        request.headers.get("User-Agent"),
        request.client.host if request.client else None,
    )
    set_session_cookie(response, settings, tokens.raw_token)
    return LoginResponse(
        mfa_required=tokens.mfa_required,
        mfa_setup_required=tokens.mfa_setup_required,
        csrf_token=tokens.csrf_token,
        user=None if tokens.mfa_required else user_to_out(user),
    )


@router.post("/mfa/verify", response_model=MeResponse)
async def verify_mfa_route(
    payload: MFAVerifyRequest,
    request: Request,
    response: Response,
    db: DB,
    context: PartialAuth,
):
    enforce_csrf(request, context)
    tokens = await verify_mfa(db, get_request_settings(request), context, payload.code)
    set_session_cookie(response, get_request_settings(request), tokens.raw_token)
    return MeResponse(user=context.user_out(), csrf_token=tokens.csrf_token)


@router.get("/me", response_model=MeResponse)
async def me_route(db: DB, context: CurrentAuth):
    csrf = await rotate_csrf(db, context)
    return MeResponse(user=context.user_out(), csrf_token=csrf)


@router.post("/logout", status_code=204)
async def logout_route(request: Request, response: Response, db: DB, context: PartialAuth):
    enforce_csrf(request, context)
    await logout(db, context)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return Response(status_code=204)


@router.post("/mfa/enroll", response_model=MFAEnrollResponse)
async def enroll_mfa_route(request: Request, db: DB, context: PartialAuth):
    enforce_csrf(request, context)
    secret, url = await enroll_mfa(db, get_request_settings(request), context)
    return MFAEnrollResponse(secret=secret, otpauth_url=url)


@router.post("/mfa/confirm", response_model=MFAConfirmResponse)
async def confirm_mfa_route(
    payload: MFAVerifyRequest, request: Request, response: Response, db: DB, context: PartialAuth
):
    enforce_csrf(request, context)
    settings = get_request_settings(request)
    codes = await confirm_mfa(db, settings, context, payload.code)
    tokens = await complete_session(db, settings, context)
    set_session_cookie(response, settings, tokens.raw_token)
    return MFAConfirmResponse(
        recovery_codes=codes, user=context.user_out(), csrf_token=tokens.csrf_token
    )


@router.post("/mfa/reset", response_model=MFAEnrollResponse)
async def reset_mfa_route(payload: MFAResetRequest, request: Request, db: DB, context: CurrentAuth):
    enforce_csrf(request, context)
    secret, url = await reset_mfa(
        db,
        get_request_settings(request),
        context,
        password=payload.password,
        reason=payload.reason,
    )
    return MFAEnrollResponse(secret=secret, otpauth_url=url)


@router.post("/mfa/disable", status_code=204)
async def disable_mfa_route(
    payload: MFADisableRequest, request: Request, db: DB, context: CurrentAuth
):
    enforce_csrf(request, context)
    await disable_mfa(db, get_request_settings(request), context, payload.password, payload.code)
    return Response(status_code=204)
