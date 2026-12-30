from functools import lru_cache

import httpx
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_SECRET_KEY = "development-only-change-me-before-production"  # noqa: S105


class Settings(BaseSettings):
    app_name: str = "MailSec Intelligence"
    environment: str = "development"
    database_url: str = "postgresql+asyncpg://mailsec:mailsec@localhost:5432/mailsec"
    redis_url: str = "redis://localhost:6379/0"
    secret_key: str = DEV_SECRET_KEY
    log_level: str = "INFO"
    allowed_hosts: str = "localhost,127.0.0.1,backend"
    secure_cookies: bool = False
    registration_enabled: bool = False
    session_ttl_hours: int = Field(default=8, ge=1, le=168)
    pre_mfa_session_ttl_minutes: int = Field(default=10, ge=2, le=60)
    telegram_bot_token: str | None = None
    telegram_proxy: str = Field(default="", repr=False, exclude=True)
    telegram_polling: bool = False
    telegram_webhook_secret: str | None = None
    telegram_api_base: str = "https://api.telegram.org"
    publisher_batch_size: int = Field(default=50, ge=1, le=200)
    publisher_max_attempts: int = Field(default=5, ge=1, le=20)
    cors_origins: str = ""
    translation_dir: str = ""
    tor_proxy: str = Field(default="", repr=False)

    @field_validator("tor_proxy")
    @classmethod
    def validate_tor_proxy(cls, value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        try:
            url = httpx.URL(value)
        except httpx.InvalidURL as exc:
            raise ValueError("Invalid Tor proxy URL") from exc
        if (
            url.scheme != "socks5h"
            or not url.host
            or not url.port
            or url.port > 65535
            or url.userinfo
            or url.path != "/"
            or url.query
            or url.fragment
        ):
            raise ValueError("Expected socks5h://host:port without credentials")
        return value

    model_config = SettingsConfigDict(
        env_prefix="MAILSEC_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        if self.environment == "production":
            if self.secret_key == DEV_SECRET_KEY:
                raise ValueError("MAILSEC_SECRET_KEY must be set in production")
            if len(self.secret_key) < 32:
                raise ValueError("MAILSEC_SECRET_KEY must contain at least 32 characters")
        return self

    @property
    def allowed_host_list(self) -> list[str]:
        return [value.strip() for value in self.allowed_hosts.split(",") if value.strip()]

    @property
    def cors_origin_list(self) -> list[str]:
        return [value.strip() for value in self.cors_origins.split(",") if value.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
