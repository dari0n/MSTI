from typing import Any


class AppError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        title: str,
        detail: str | None = None,
        errors: list[dict[str, Any]] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(detail or title)
        self.status_code = status_code
        self.code = code
        self.title = title
        self.detail = detail or title
        self.errors = errors
        self.headers = headers


def unauthorized(detail: str = "Authentication is required") -> AppError:
    return AppError(401, "UNAUTHORIZED", "Unauthorized", detail)


def forbidden(detail: str = "Permission denied") -> AppError:
    return AppError(403, "FORBIDDEN", "Forbidden", detail)


def not_found(resource: str = "Resource") -> AppError:
    return AppError(404, "NOT_FOUND", "Not found", f"{resource} was not found")


def conflict(code: str, detail: str) -> AppError:
    return AppError(409, code, "Conflict", detail)
