"""Networking policy for official advisory feeds."""

import httpx

from app.connectors.builtin import DEFAULT_RSS_URL, ConnectorError
from app.core.config import Settings
from app.core.errors import AppError

OFFICIAL = {"CISA_KEV", "NVD_CVE", "OSV", "CVE_ORG", "RED_HAT_CVE", "GITHUB_ADVISORIES"}


def validate_route(settings: Settings, kind: str, config: dict) -> None:
    enabled = config.get("use_tor", False)
    if type(enabled) is not bool:
        raise AppError(422, "INVALID_ROUTE", "Invalid route", "use_tor must be boolean")
    if not enabled:
        return
    if kind not in OFFICIAL and not (
        kind == "RSS_ATOM" and config.get("feed_url") == DEFAULT_RSS_URL
    ):
        raise AppError(
            422,
            "TOR_ENDPOINT",
            "Invalid route",
            "Через Tor доступна только встроенная лента Red Hat RHSA.",
        )
    if not settings.tor_proxy:
        raise AppError(
            422,
            "TOR_UNAVAILABLE",
            "Tor unavailable",
            "Прокси Tor не настроен на сервере. Прямой сбор не выполнялся.",
        )


def source_client(settings: Settings, kind: str, config: dict) -> httpx.AsyncClient:
    try:
        validate_route(settings, kind, config)
    except AppError as exc:
        raise ConnectorError(exc.detail) from exc
    tor = config.get("use_tor", False)
    return httpx.AsyncClient(
        proxy=settings.tor_proxy if tor else None,
        trust_env=not tor,
        timeout=httpx.Timeout(60.0 if tor else 30.0),
        follow_redirects=False,
        headers={"User-Agent": "MailSec-Intelligence/2.0", "Accept": "application/json"},
    )
