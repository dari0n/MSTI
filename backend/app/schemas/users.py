from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field, field_validator


class ManagedUserOut(BaseModel):
    id: UUID
    email: EmailStr
    roles: list[str]
    permissions: list[str]
    mfa_enabled: bool
    is_active: bool
    resource_version: int
    created_at: datetime
    updated_at: datetime


class UserListResponse(BaseModel):
    items: list[ManagedUserOut]
    total: int
    limit: int
    offset: int


class UserRoleUpdate(BaseModel):
    role: Literal["ADMIN", "READ_ONLY"]
    reason: str = Field(min_length=3, max_length=1000)

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 3:
            raise ValueError("Reason must contain at least 3 characters")
        return normalized
