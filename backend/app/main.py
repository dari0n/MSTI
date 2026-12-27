from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.router import router as api_router
from app.core.config import Settings, get_settings
from app.core.database import build_engine, build_sessionmaker
from app.core.errors import AppError
from app.core.logging import configure_logging, get_logger, request_id_var
from app.services.report_cache import ReportCache

REQUEST_COUNT = Counter("mailsec_http_requests_total", "HTTP requests", ["method", "status"])
REQUEST_DURATION = Histogram(
    "mailsec_http_request_duration_seconds", "HTTP request duration", ["method"]
)


def problem_response(
    request: Request, status: int, code: str, title: str, detail: str, errors=None, headers=None
):
    payload = {
        "type": f"https://mailsec.local/problems/{code.lower().replace('_', '-')}",
        "title": title,
        "status": status,
        "detail": detail,
        "instance": request.url.path,
        "code": code,
        "request_id": request_id_var.get(),
    }
    if errors:
        payload["errors"] = errors
    return JSONResponse(
        payload, status_code=status, headers=headers, media_type="application/problem+json"
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    logger = get_logger(__name__)
    engine = build_engine(settings)
    sessionmaker = build_sessionmaker(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        await engine.dispose()

    app = FastAPI(
        title="MailSec Intelligence API",
        version="0.1.0",
        docs_url="/docs" if settings.environment != "production" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.environment != "production" else None,
        lifespan=lifespan,
    )
    app.state.reports = ReportCache()
    app.state.settings = settings
    app.state.engine = engine
    app.state.sessionmaker = sessionmaker
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)
    if settings.cors_origin_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origin_list,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
            allow_headers=["Content-Type", "X-CSRF-Token", "If-Match", "Idempotency-Key"],
        )

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        request_id = request.headers.get("X-Request-ID", str(uuid4()))[:100]
        token = request_id_var.set(request_id)
        try:
            with REQUEST_DURATION.labels(request.method).time():
                response = await call_next(request)
            REQUEST_COUNT.labels(request.method, str(response.status_code)).inc()
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["X-Frame-Options"] = "DENY"
            return response
        finally:
            request_id_var.reset(token)

    @app.exception_handler(AppError)
    async def app_error_handler(request: Request, exc: AppError):
        return problem_response(
            request, exc.status_code, exc.code, exc.title, exc.detail, exc.errors, exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        errors = [
            {
                "field": ".".join(str(part) for part in error["loc"]),
                "code": error["type"],
                "message": error["msg"],
            }
            for error in exc.errors()
        ]
        return problem_response(
            request,
            422,
            "VALIDATION_ERROR",
            "Validation failed",
            "One or more fields are invalid",
            errors,
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException):
        code = "UNAUTHORIZED" if exc.status_code == 401 else "HTTP_ERROR"
        return problem_response(request, exc.status_code, code, "HTTP error", str(exc.detail))

    @app.exception_handler(Exception)
    async def unexpected_error_handler(request: Request, exc: Exception):
        logger.error("http.unhandled_error", error=str(exc), exc_info=True)
        return problem_response(
            request, 500, "INTERNAL_ERROR", "Internal server error", "Unexpected server error"
        )

    app.include_router(api_router, prefix="/api/v1")

    @app.get("/", include_in_schema=False)
    async def root():
        return {"name": settings.app_name, "api": "/api/v1", "status": "running"}

    @app.get("/metrics", include_in_schema=False)
    async def metrics():
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return app


app = create_app()
