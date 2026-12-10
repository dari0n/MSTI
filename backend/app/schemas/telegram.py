from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
RELEVANCE = {"DIRECT_MATCH", "POTENTIAL_MATCH", "RELATED", "NOT_AFFECTED", "UNKNOWN"}


class ChatSettingsIn(BaseModel):
    language: str = Field(default="ru", min_length=2, max_length=10)
    severity: list[str] = ["CRITICAL", "HIGH"]
    categories: list[str] = []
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

    @field_validator("asset_relevance")
    @classmethod
    def validate_relevance(cls, value: list[str]) -> list[str]:
        if not set(value) <= RELEVANCE:
            raise ValueError("asset_relevance contains unsupported values")
        return sorted(set(value))

    @field_validator("publication_mode")
    @classmethod
    def validate_mode(cls, value: str) -> str:
        if value not in {"AUTOMATIC", "APPROVAL_REQUIRED"}:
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
    blocked_until: datetime
    reason: str = Field(min_length=3, max_length=1000)
