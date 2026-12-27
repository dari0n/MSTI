import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    literal_column,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, utcnow


class Source(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "sources"

    name: Mapped[str] = mapped_column(String(150))
    type: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    base_url: Mapped[str] = mapped_column(String(500))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    config_ciphertext: Mapped[str] = mapped_column(Text, default="")
    poll_interval_seconds: Mapped[int] = mapped_column(Integer, default=3600)
    version: Mapped[int] = mapped_column(Integer, default=1)
    health: Mapped["SourceHealth"] = relationship(
        back_populates="source", cascade="all, delete-orphan", uselist=False, lazy="selectin"
    )


class SourceHealth(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "source_health"

    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sources.id", ondelete="CASCADE"), unique=True
    )
    status: Mapped[str] = mapped_column(String(30), default="NEVER_RUN")
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    last_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    item_count: Mapped[int] = mapped_column(Integer, default=0)
    checkpoint: Mapped[dict] = mapped_column(JSON, default=dict)
    source: Mapped[Source] = relationship(back_populates="health")


class SourceFetchHistory(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "source_fetch_history"

    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sources.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(30))
    http_status: Mapped[int | None] = mapped_column(Integer)
    items_received: Mapped[int] = mapped_column(Integer, default=0)
    items_created: Mapped[int] = mapped_column(Integer, default=0)
    items_updated: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SourceItem(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "source_items"
    __table_args__ = (
        UniqueConstraint("source_id", "external_id", name="source_external_id"),
        Index("ix_source_items_url", "canonical_url", postgresql_using="hash"),
    )

    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sources.id"), index=True)
    external_id: Mapped[str] = mapped_column(String(255))
    canonical_url: Mapped[str | None] = mapped_column(String(2000))
    content_hash: Mapped[str] = mapped_column(String(64))
    language: Mapped[str] = mapped_column(String(10), default="en")
    source_published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    raw_payload: Mapped[dict] = mapped_column(JSON)
    content_text: Mapped[str] = mapped_column(Text, default="")


class Vulnerability(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "vulnerabilities"

    record_type: Mapped[str] = mapped_column(String(20), default="CVE")
    title: Mapped[str] = mapped_column(String(500))
    canonical_summary: Mapped[str] = mapped_column(Text, default="")
    normalization_key: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    categories: Mapped[list[str]] = mapped_column(JSON, default=list)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    version: Mapped[int] = mapped_column(Integer, default=1)
    cve: Mapped["CVERecord | None"] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan", uselist=False, lazy="selectin"
    )


Index("ix_vulnerabilities_feed", Vulnerability.first_seen_at.desc(), Vulnerability.id)


SIMPLE_CONFIG = literal_column("'simple'::regconfig")
SEARCH_VECTOR = func.to_tsvector(
    SIMPLE_CONFIG, Vulnerability.title + literal_column("' '") + Vulnerability.canonical_summary
)
# Match PostgreSQL's reflected casts and grouping for Alembic comparisons.
Vulnerability.__table__.append_constraint(
    Index(
        "ix_vulnerabilities_words",
        literal_column(
            "to_tsvector('simple'::regconfig, (title::text || ' '::text) || canonical_summary)"
        ),
        info={"postgresql_only": True},
        postgresql_using="gin",
    ).ddl_if(dialect="postgresql")
)


class CVERecord(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "cve_records"

    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), unique=True, index=True
    )
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    cve_status: Mapped[str | None] = mapped_column(String(50))
    cvss_score: Mapped[float | None] = mapped_column(Numeric(3, 1))
    cvss_version: Mapped[str | None] = mapped_column(String(20))
    cvss_vector: Mapped[str | None] = mapped_column(String(255))
    cvss_source: Mapped[str | None] = mapped_column(String(255))
    cwe_ids: Mapped[list] = mapped_column(JSON, default=list)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    vulnerability: Mapped[Vulnerability] = relationship(back_populates="cve")


class VulnerabilitySource(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "vulnerability_sources"
    __table_args__ = (
        UniqueConstraint("vulnerability_id", "source_item_id", name="vulnerability_source_item"),
    )

    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True
    )
    source_item_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("source_items.id", ondelete="CASCADE"), index=True
    )
    extraction_method: Mapped[str] = mapped_column(String(50), default="CONNECTOR")
    confidence: Mapped[float] = mapped_column(Numeric(3, 2), default=1.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VulnerabilitySnapshot(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "vulnerability_snapshots"
    __table_args__ = (
        UniqueConstraint("vulnerability_id", "revision", name="uq_snapshot_revision"),
    )

    revision: Mapped[int | None] = mapped_column(Integer)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True
    )
    source_item_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("source_items.id", ondelete="CASCADE"), index=True
    )
    content_hash: Mapped[str] = mapped_column(String(64))
    snapshot_json: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AffectedProduct(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "affected_products"
    __table_args__ = (
        UniqueConstraint(
            "vulnerability_id",
            "source_item_id",
            "vendor",
            "product",
            "cpe23",
            name="affected_product_identity",
        ),
    )

    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True
    )
    source_item_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source_items.id"), index=True)
    vendor: Mapped[str] = mapped_column(String(255), default="")
    product: Mapped[str] = mapped_column(String(255), default="")
    cpe23: Mapped[str] = mapped_column(String(1000), default="", index=True)
    patch_status: Mapped[str] = mapped_column(String(30), default="UNKNOWN")
    applicability_conditions: Mapped[dict] = mapped_column(JSON, default=dict)
    version_ranges: Mapped[list["AffectedVersionRange"]] = relationship(
        back_populates="affected_product", cascade="all, delete-orphan", lazy="selectin"
    )


class AffectedVersionRange(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "affected_version_ranges"
    __table_args__ = (
        UniqueConstraint(
            "affected_product_id", "identity_hash", name="affected_version_range_identity"
        ),
        CheckConstraint(
            "introduced IS NOT NULL OR fixed IS NOT NULL OR last_affected IS NOT NULL "
            "OR start_including IS NOT NULL OR start_excluding IS NOT NULL "
            "OR end_including IS NOT NULL OR end_excluding IS NOT NULL "
            "OR all_versions = TRUE OR CAST(exact_versions AS TEXT) != '[]'",
            name="affected_version_range_has_evidence",
        ),
    )

    affected_product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("affected_products.id", ondelete="CASCADE"), index=True
    )
    version_scheme: Mapped[str] = mapped_column(String(40), default="OPAQUE")
    status: Mapped[str] = mapped_column(String(20), default="AFFECTED")
    introduced: Mapped[str | None] = mapped_column(String(255))
    fixed: Mapped[str | None] = mapped_column(String(255))
    last_affected: Mapped[str | None] = mapped_column(String(255))
    start_including: Mapped[str | None] = mapped_column(String(255))
    start_excluding: Mapped[str | None] = mapped_column(String(255))
    end_including: Mapped[str | None] = mapped_column(String(255))
    end_excluding: Mapped[str | None] = mapped_column(String(255))
    excluded_versions: Mapped[list[str]] = mapped_column(JSON, default=list)
    exact_versions: Mapped[list[str]] = mapped_column(JSON, default=list)
    all_versions: Mapped[bool] = mapped_column(Boolean, default=False)
    identity_hash: Mapped[str] = mapped_column(String(64))
    affected_product: Mapped[AffectedProduct] = relationship(back_populates="version_ranges")


class Favorite(Base):
    __tablename__ = "vulnerability_favorites"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True
    )
    seen_version: Mapped[int] = mapped_column(Integer)


class VulnerabilityTag(Base):
    __tablename__ = "vulnerability_tags"

    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True
    )
    origin: Mapped[str] = mapped_column(String(36), primary_key=True)
    key: Mapped[str] = mapped_column(String(160), primary_key=True)
    label: Mapped[str] = mapped_column(String(120))


Index("ix_vulnerability_tags_lookup", VulnerabilityTag.key, VulnerabilityTag.vulnerability_id)

for table, fields in [
    (Vulnerability.__table__, ["title", "normalization_key", "canonical_summary"]),
    (CVERecord.__table__, ["cve_id"]),
]:
    Index(
        f"ix_{table.name}_fragment",
        *(table.c[field] for field in fields),
        info={"postgresql_only": True},
        postgresql_using="gin",
        postgresql_ops={field: "gin_trgm_ops" for field in fields},
    ).ddl_if(dialect="postgresql")
