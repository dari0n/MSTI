from datetime import datetime
from typing import Generic, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, computed_field

T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    items: list[T]
    next_cursor: str | None = None
    total: int | None = None


class OperationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    operation_id: UUID = Field(validation_alias="id")
    status: str
    progress: int = 0
    result_ref: str | None = None
    error: str | None = None

    @computed_field
    @property
    def status_url(self) -> str:
        return f"/api/v1/operations/{self.operation_id}"


class ActionRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    actor_user_id: UUID | None
    actor_type: str
    action: str
    target_type: str
    target_id: str
    reason: str | None
    request_id: str | None
    before_json: dict | None
    after_json: dict | None
    created_at: datetime
