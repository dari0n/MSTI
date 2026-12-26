"""Enforce the existing one-to-one CVE relationship on migrated databases."""

from alembic import op

revision = "cc31ad470d81"
down_revision = "ab41d5732e51"


def upgrade():
    # An index avoids rebuilding the table on SQLite. Never discard duplicate data.
    op.create_index(
        "ix_cve_records_vulnerability_id", "cve_records", ["vulnerability_id"], unique=True
    )


def downgrade():
    op.drop_index("ix_cve_records_vulnerability_id", table_name="cve_records")
