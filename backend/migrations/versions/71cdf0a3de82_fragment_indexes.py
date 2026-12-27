"""Cover tag lookups and index literal fragment searches on PostgreSQL."""

from alembic import op

revision = "71cdf0a3de82"
down_revision = "ef2100aaf301"


def upgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
        for table, fields in [
            ("vulnerabilities", ["title", "normalization_key", "canonical_summary"]),
            ("cve_records", ["cve_id"]),
        ]:
            op.create_index(
                f"ix_{table}_fragment",
                table,
                fields,
                postgresql_using="gin",
                postgresql_ops={field: "gin_trgm_ops" for field in fields},
            )
    op.create_index(
        "ix_vulnerability_tags_lookup", "vulnerability_tags", ["key", "vulnerability_id"]
    )
    op.drop_index("ix_vulnerability_tags_key", table_name="vulnerability_tags")


def downgrade():
    op.create_index("ix_vulnerability_tags_key", "vulnerability_tags", ["key"])
    op.drop_index("ix_vulnerability_tags_lookup", table_name="vulnerability_tags")
    if op.get_bind().dialect.name == "postgresql":
        # Other applications may share pg_trgm.
        for table in ("cve_records", "vulnerabilities"):
            op.drop_index(f"ix_{table}_fragment", table_name=table)
