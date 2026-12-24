import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path


def test_backfill(tmp_path):
    path = tmp_path / "tags.db"

    def migrate(*args):
        subprocess.run(  # noqa: S603 - fixed Alembic commands in an isolated test database
            [sys.executable, "-m", "alembic", *args],
            check=True,
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "MAILSEC_DATABASE_URL": f"sqlite+aiosqlite:///{path}"},
        )

    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE vulnerabilities(id CHAR(32) PRIMARY KEY);
            CREATE TABLE affected_products(id INTEGER, vulnerability_id CHAR(32),
                source_item_id CHAR(32),product TEXT,cpe23 TEXT, applicability_conditions JSON);
            CREATE TABLE affected_version_ranges(affected_product_id INTEGER,status TEXT);
            INSERT INTO affected_version_ranges VALUES (3,'UNAFFECTED');
        """)
        for i, name in enumerate(["Mail", "mail", "Platform", "Other"], 1):
            db.execute(
                "INSERT INTO affected_products VALUES(?,?,?,?,?,?)",
                (i, "a" * 32, "b" * 32, name, "", '{"vulnerable":false}' if i == 4 else "{}"),
            )
        db.commit()
        migrate("stamp", "b1af53ec2749")
        migrate("upgrade", "21922c33ade1")
        assert db.execute("SELECT key FROM vulnerability_tags").fetchall() == [("mail",)]
        migrate("downgrade", "b1af53ec2749")
        assert not db.execute(
            "SELECT name FROM sqlite_master WHERE name='vulnerability_tags'"
        ).fetchall()
