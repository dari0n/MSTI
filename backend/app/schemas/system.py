from pydantic import BaseModel, Field


class SettingsUpdate(BaseModel):
    values: dict
    reason: str = Field(min_length=3, max_length=1000)


class SettingsOut(BaseModel):
    values: dict
    secret_metadata: dict
    resource_version: int
