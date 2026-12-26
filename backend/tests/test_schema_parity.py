import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path


def test_full_migration_cycle_and_model_parity(tmp_path):
    path = tmp_path / "schema.db"

    def migrate(*args):
        subprocess.run(  # noqa: S603 - fixed Alembic actions on an isolated database
            [sys.executable, "-m", "alembic", *args],
            check=True,
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "MAILSEC_DATABASE_URL": f"sqlite+aiosqlite:///{path}"},
        )

    migrate("upgrade", "head")
    migrate("check")
    with closing(sqlite3.connect(path)) as db:
        indexes = db.execute("PRAGMA index_list(cve_records)").fetchall()
        assert any(row[1] == "ix_cve_records_vulnerability_id" and row[2] for row in indexes)
    migrate("downgrade", "base")
    migrate("upgrade", "head")
    migrate("check")
