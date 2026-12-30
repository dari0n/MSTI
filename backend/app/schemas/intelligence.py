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
    poll_interval_seconds: int = Field(default=300, ge=60, le=604800)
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
    poll_interval_seconds: int | None = Field(default=None, ge=60, le=604800)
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
    tor_configured: bool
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


class SourceFetchHistoryOut(BaseModel):
    id: UUID
    source_id: UUID
    status: str
    http_status: int | None
    items_received: int
    items_created: int
    items_updated: int
    duration_ms: int
    error: str | None
    started_at: datetime
    finished_at: datetime | None


class SourceItemOut(BaseModel):
    id: UUID
    source_id: UUID
    external_id: str
    canonical_url: str | None
    content_hash: str
    language: str
    source_published_at: datetime | None
    source_modified_at: datetime | None
    fetched_at: datetime
    content_preview: str
    created_at: datetime
    updated_at: datetime


class SourceItemDetailOut(SourceItemOut):
    content_text: str
    raw_payload: dict


class VulnerabilityOut(BaseModel):
    id: UUID
    record_type: str
    cve_id: str | None
    advisory_id: str | None
    title: str
    canonical_summary: str
    cvss_score: float | None
    cvss_version: str | None
    cvss_source: str | None = None
    cvss_vector: str | None
    cve_status: str | None
    cwe_ids: list[str]
    categories: list[str]
    published_at: datetime | None
    last_modified_at: datetime | None
    first_seen_at: datetime
    last_seen_at: datetime
    sources: list[str]
    source_links: list[dict] = []


class AffectedVersionRangeOut(BaseModel):
    id: UUID
    version_scheme: str
    status: str
    introduced: str | None
    fixed: str | None
    last_affected: str | None
    start_including: str | None
    start_excluding: str | None
    end_including: str | None
    end_excluding: str | None
    excluded_versions: list[str]
    exact_versions: list[str]
    all_versions: bool


class AffectedProductOut(BaseModel):
    vendor: str
    product: str
    cpe23: str
    patch_status: str
    conditions: dict
    version_ranges: list[AffectedVersionRangeOut]


class AffectedProductIdentityOut(BaseModel):
    vendor: str
    product: str


class TagInput(BaseModel):
    label: str = Field(min_length=1, max_length=120)


class TagOut(BaseModel):
    key: str
    label: str
    manual: bool
    product: bool


class VulnerabilityDetailOut(VulnerabilityOut):
    version: int
    tags: list[TagOut] = Field(default_factory=list)
    assessments: list[dict] = []
    affected_products: list[AffectedProductOut]
    snapshots_count: int
