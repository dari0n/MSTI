"""Index PostgreSQL advisory titles and descriptions."""

from alembic import op

revision = "ef2100aaf301"
down_revision = "df80a2319a17"


def upgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""CREATE INDEX ix_vulnerabilities_words ON vulnerabilities USING gin
        (to_tsvector('simple'::regconfig, title || ' ' || canonical_summary))""")


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.drop_index("ix_vulnerabilities_words", table_name="vulnerabilities")
