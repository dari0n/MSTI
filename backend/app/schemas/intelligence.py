from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

SOURCE_TYPES = {
    "CISA_KEV",
    "NVD_CVE",
    "OSV",
    "CVE_ORG",
    "GITHUB_ADVISORIES",
    "RSS_ATOM",
    "RED_HAT_CVE",
}


class SourceBase(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    enabled: bool = True
    poll_interval_seconds: int = Field(default=3600, ge=300, le=604800)
    config: dict = Field(default_factory=dict)


class SourceCreate(SourceBase):
    type: str

    @field_validator("type")
    @classmethod
    def supported_type(cls, value: str) -> str:
        value = value.upper()
        if value not in SOURCE_TYPES:
            supported = ", ".join(sorted(SOURCE_TYPES))
            raise ValueError(f"Supported source types: {supported}")
        return value


class SourceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=150)
    enabled: bool | None = None
    poll_interval_seconds: int | None = Field(default=None, ge=300, le=604800)
    config: dict | None = None


class SourceHealthOut(BaseModel):
    status: str
    consecutive_failures: int
    last_started_at: datetime | None
    last_success_at: datetime | None
    last_error: str | None
    next_run_at: datetime | None
    item_count: int


class SourceOut(BaseModel):
    id: UUID
    name: str
    type: str
    base_url: str
    enabled: bool
    poll_interval_seconds: int
    config: dict
    resource_version: int
    health: SourceHealthOut
    created_at: datetime
    updated_at: datetime


class SyncResult(BaseModel):
    source_id: UUID
    status: str
    items_received: int
    items_created: int
    items_updated: int
    error: str | None = None


class VulnerabilityOut(BaseModel):
    id: UUID
    record_type: str
    cve_id: str | None
    advisory_id: str | None
    title: str
    canonical_summary: str
    cvss_score: float | None
    cvss_version: str | None
    cvss_vector: str | None
    cve_status: str | None
    cwe_ids: list[str]
    published_at: datetime | None
    last_modified_at: datetime | None
    first_seen_at: datetime
    last_seen_at: datetime
    sources: list[str]


class VulnerabilityDetailOut(VulnerabilityOut):
    affected_products: list[dict]
    snapshots_count: int
