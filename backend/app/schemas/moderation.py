from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.telegram import VendorProductIn


class ModerationHistoryOut(BaseModel):
    id: UUID
    action: str
    actor_user_id: UUID | None
    reason: str | None
    created_at: datetime


class ModerationItemOut(BaseModel):
    id: UUID
    chat_id: UUID
    chat_title: str
    telegram_chat_id: int
    vulnerability_id: UUID
    vulnerability_revision: int
    kind: str
    subject: str
    title: str
    severity: str | None
    reason_code: str
    matched_products: list[VendorProductIn] = Field(default_factory=list)
    text: str
    status: str
    resource_version: int
    decided_by_user_id: UUID | None
    decision_reason: str | None
    decided_at: datetime | None
    publication_id: UUID | None
    created_at: datetime
    updated_at: datetime


class ModerationDetailOut(ModerationItemOut):
    history: list[ModerationHistoryOut]
