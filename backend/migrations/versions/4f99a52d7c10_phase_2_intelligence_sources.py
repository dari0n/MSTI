"""phase 2 intelligence sources

Revision ID: 4f99a52d7c10
Revises: b9427ec6a8cf
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "4f99a52d7c10"
down_revision: Union[str, None] = "b9427ec6a8cf"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "sources",
        sa.Column("name", sa.String(150), nullable=False),
        sa.Column("type", sa.String(40), nullable=False),
        sa.Column("base_url", sa.String(500), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("config_ciphertext", sa.Text(), nullable=False),
        sa.Column("poll_interval_seconds", sa.Integer(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sources")),
    )
    op.create_index(op.f("ix_sources_enabled"), "sources", ["enabled"], unique=False)
    op.create_index(op.f("ix_sources_type"), "sources", ["type"], unique=True)
    op.create_table(
        "vulnerabilities",
        sa.Column("record_type", sa.String(20), nullable=False),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("canonical_summary", sa.Text(), nullable=False),
        sa.Column("normalization_key", sa.String(255), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerabilities")),
    )
    op.create_index(op.f("ix_vulnerabilities_last_seen_at"), "vulnerabilities", ["last_seen_at"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_normalization_key"), "vulnerabilities", ["normalization_key"], unique=True)
    op.create_table(
        "cve_records",
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("cve_id", sa.String(32), nullable=False),
        sa.Column("cve_status", sa.String(50), nullable=True),
        sa.Column("cvss_score", sa.Numeric(3, 1), nullable=True),
        sa.Column("cvss_version", sa.String(20), nullable=True),
        sa.Column("cvss_vector", sa.String(255), nullable=True),
        sa.Column("cvss_source", sa.String(255), nullable=True),
        sa.Column("cwe_ids", sa.JSON(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE", name=op.f("fk_cve_records_vulnerability_id_vulnerabilities")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cve_records")),
    )
    op.create_index(op.f("ix_cve_records_cve_id"), "cve_records", ["cve_id"], unique=True)
    op.create_table(
        "source_health",
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False),
        sa.Column("last_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("item_count", sa.Integer(), nullable=False),
        sa.Column("checkpoint", sa.JSON(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="CASCADE", name=op.f("fk_source_health_source_id_sources")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_source_health")),
        sa.UniqueConstraint("source_id", name=op.f("uq_source_health_source_id")),
    )
    op.create_index(op.f("ix_source_health_next_run_at"), "source_health", ["next_run_at"], unique=False)
    op.create_table(
        "source_fetch_history",
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("items_received", sa.Integer(), nullable=False),
        sa.Column("items_created", sa.Integer(), nullable=False),
        sa.Column("items_updated", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="CASCADE", name=op.f("fk_source_fetch_history_source_id_sources")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_source_fetch_history")),
    )
    op.create_index(op.f("ix_source_fetch_history_source_id"), "source_fetch_history", ["source_id"], unique=False)
    op.create_table(
        "source_items",
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("external_id", sa.String(255), nullable=False),
        sa.Column("canonical_url", sa.String(2000), nullable=True),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("language", sa.String(10), nullable=False),
        sa.Column("source_published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("raw_payload", sa.JSON(), nullable=False),
        sa.Column("content_text", sa.Text(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], name=op.f("fk_source_items_source_id_sources")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_source_items")),
        sa.UniqueConstraint("source_id", "external_id", name="source_external_id"),
    )
    op.create_index(op.f("ix_source_items_source_id"), "source_items", ["source_id"], unique=False)
    op.create_table(
        "affected_products",
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("source_item_id", sa.Uuid(), nullable=False),
        sa.Column("vendor", sa.String(255), nullable=False),
        sa.Column("product", sa.String(255), nullable=False),
        sa.Column("cpe23", sa.String(1000), nullable=True),
        sa.Column("patch_status", sa.String(30), nullable=False),
        sa.Column("applicability_conditions", sa.JSON(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["source_item_id"], ["source_items.id"], name=op.f("fk_affected_products_source_item_id_source_items")),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE", name=op.f("fk_affected_products_vulnerability_id_vulnerabilities")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_affected_products")),
        sa.UniqueConstraint("vulnerability_id", "source_item_id", "vendor", "product", name="affected_product_identity"),
    )
    op.create_index(op.f("ix_affected_products_cpe23"), "affected_products", ["cpe23"], unique=False)
    op.create_index(op.f("ix_affected_products_source_item_id"), "affected_products", ["source_item_id"], unique=False)
    op.create_index(op.f("ix_affected_products_vulnerability_id"), "affected_products", ["vulnerability_id"], unique=False)
    op.create_table(
        "vulnerability_snapshots",
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("source_item_id", sa.Uuid(), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("snapshot_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["source_item_id"], ["source_items.id"], ondelete="CASCADE", name=op.f("fk_vulnerability_snapshots_source_item_id_source_items")),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE", name=op.f("fk_vulnerability_snapshots_vulnerability_id_vulnerabilities")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerability_snapshots")),
        sa.UniqueConstraint("vulnerability_id", "source_item_id", "content_hash", name="vulnerability_snapshot_hash"),
    )
    op.create_index(op.f("ix_vulnerability_snapshots_source_item_id"), "vulnerability_snapshots", ["source_item_id"], unique=False)
    op.create_index(op.f("ix_vulnerability_snapshots_vulnerability_id"), "vulnerability_snapshots", ["vulnerability_id"], unique=False)
    op.create_table(
        "vulnerability_sources",
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("source_item_id", sa.Uuid(), nullable=False),
        sa.Column("extraction_method", sa.String(50), nullable=False),
        sa.Column("confidence", sa.Numeric(3, 2), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["source_item_id"], ["source_items.id"], ondelete="CASCADE", name=op.f("fk_vulnerability_sources_source_item_id_source_items")),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE", name=op.f("fk_vulnerability_sources_vulnerability_id_vulnerabilities")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerability_sources")),
        sa.UniqueConstraint("vulnerability_id", "source_item_id", name="vulnerability_source_item"),
    )
    op.create_index(op.f("ix_vulnerability_sources_source_item_id"), "vulnerability_sources", ["source_item_id"], unique=False)
    op.create_index(op.f("ix_vulnerability_sources_vulnerability_id"), "vulnerability_sources", ["vulnerability_id"], unique=False)

    connection = op.get_bind()
    permission_table = sa.table("permissions", sa.column("id", sa.Uuid), sa.column("code", sa.String), sa.column("description", sa.String))
    import uuid
    codes = ("source:read", "source:write", "source:sync", "vulnerability:read")
    permission_ids = {code: uuid.uuid4() for code in codes}
    op.bulk_insert(permission_table, [{"id": permission_ids[code], "code": code, "description": code} for code in codes])
    admin_id = connection.execute(sa.text("SELECT id FROM roles WHERE code='ADMIN'")).scalar()
    if admin_id:
        role_permissions = sa.table("role_permissions", sa.column("role_id", sa.Uuid), sa.column("permission_id", sa.Uuid))
        op.bulk_insert(role_permissions, [{"role_id": admin_id, "permission_id": permission_id} for permission_id in permission_ids.values()])


def downgrade() -> None:
    op.execute("DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE code IN ('source:read','source:write','source:sync','vulnerability:read'))")
    op.execute("DELETE FROM permissions WHERE code IN ('source:read','source:write','source:sync','vulnerability:read')")
    for table in ("vulnerability_sources", "vulnerability_snapshots", "affected_products", "source_items", "source_fetch_history", "source_health", "cve_records", "vulnerabilities", "sources"):
        op.drop_table(table)
