from datetime import datetime
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from app.services.categories import CATEGORIES
from app.services.post_template import validate_template

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
RELEVANCE = {"DIRECT_MATCH", "POTENTIAL_MATCH", "RELATED", "NOT_AFFECTED", "UNKNOWN"}


class VendorProductIn(BaseModel):
    vendor: str = Field(default="", max_length=255)
    product: str = Field(default="", max_length=255)

    @field_validator("vendor", "product")
    @classmethod
    def strip_names(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def vendor_or_product_present(self):
        if not self.vendor and not self.product:
            raise ValueError("vendor or product must be provided")
        return self


class ChatSettingsIn(BaseModel):
    daily_at: str = Field(default="", pattern=r"^(([01][0-9]|2[0-3]):[0-5][0-9])?$")
    signal_alerts: bool = Field(default=False, strict=True)
    edit_updates: bool = Field(default=False, strict=True)
    post_template: str = Field(default="", max_length=1000)
    check_template = field_validator("post_template")(validate_template)

    language: str = Field(default="ru", min_length=2, max_length=10)
    severity: list[str] = ["CRITICAL", "HIGH"]
    categories: list[str] = []
    vendor_products: list[VendorProductIn] = []
    asset_relevance: list[str] = ["DIRECT_MATCH", "POTENTIAL_MATCH"]
    exploit_intelligence: dict = {"confirmed": True, "kev": True, "public_poc": False}
    weekly_digest: dict = {
        "enabled": True,
        "day": "MONDAY",
        "time": "09:00",
        "timezone": "Europe/Amsterdam",
    }
    publication_mode: str = "APPROVAL_REQUIRED"
    publication_frequency_seconds: int = Field(default=60, ge=0, le=86400)

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, value: list[str]) -> list[str]:
        if not value or not set(value) <= SEVERITIES:
            raise ValueError("severity contains unsupported values")
        return sorted(set(value))

    @field_validator("categories")
    @classmethod
    def validate_categories(cls, value: list[str]) -> list[str]:
        if not set(value) <= CATEGORIES:
            raise ValueError("categories contains unsupported values")
        return sorted(set(value))

    @field_validator("vendor_products")
    @classmethod
    def deduplicate_products(cls, value: list[VendorProductIn]) -> list[VendorProductIn]:
        unique = {(item.vendor.casefold(), item.product.casefold()): item for item in value}
        return [unique[key] for key in sorted(unique)]

    @field_validator("asset_relevance")
    @classmethod
    def validate_relevance(cls, value: list[str]) -> list[str]:
        if not set(value) <= RELEVANCE:
            raise ValueError("asset_relevance contains unsupported values")
        return sorted(set(value))

    @field_validator("publication_mode")
    @classmethod
    def validate_mode(cls, value: str) -> str:
        if value not in {"AUTOMATIC", "APPROVAL_REQUIRED", "LIVE_CVE", "PRIORITY_CVE"}:
            raise ValueError("unsupported publication_mode")
        return value


class TelegramChatCreate(BaseModel):
    telegram_chat_id: int
    title: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=4000)


class TelegramChatUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=4000)
    settings: ChatSettingsIn | None = None


class ChatSettingsOut(ChatSettingsIn):
    pass


class TelegramChatOut(BaseModel):
    id: UUID
    telegram_chat_id: int
    title: str
    description: str | None
    enabled: bool
    blocked_until: datetime | None
    removed_at: datetime | None
    resource_version: int
    settings: ChatSettingsOut
    created_at: datetime
    updated_at: datetime


class PublicationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    chat_id: UUID
    delivery_key: str
    kind: str
    scheduled: bool = False
    edited: bool = False
    subject: str | None = None
    hourly_preview: str | None = None
    status: str
    publication_reason: str
    telegram_message_id: int | None
    attempt_count: int
    next_attempt_at: datetime | None
    sent_at: datetime | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime


class BlockChatRequest(BaseModel):
    blocked_until: AwareDatetime
    reason: str = Field(min_length=3, max_length=1000)
