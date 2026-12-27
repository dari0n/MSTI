import os

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine


@pytest.mark.integration
async def test_postgresql_schema_is_available():
    url = os.environ.get("MAILSEC_TEST_DATABASE_URL")
    if not url:
        pytest.skip("MAILSEC_TEST_DATABASE_URL is not configured")
    engine = create_async_engine(url)
    try:
        async with engine.connect() as connection:
            assert (await connection.execute(text("SELECT 1"))).scalar_one() == 1
            result = await connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.tables "
                    "WHERE table_schema='public' AND table_name IN "
                    "('users','mfa_credentials','telegram_chats','telegram_publications','audit_logs')"
                )
            )
            assert result.scalar_one() == 5
            version = (
                await connection.execute(text("SELECT version_num FROM alembic_version"))
            ).scalar_one()
            assert version
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_postgresql_word_index():
    from sqlalchemy import insert, select

    from app.models.intelligence import Vulnerability
    from app.services.intelligence import feed_search

    url = os.environ.get("MAILSEC_TEST_DATABASE_URL")
    if not url:
        pytest.skip("MAILSEC_TEST_DATABASE_URL is not configured")
    engine = create_async_engine(url)
    try:
        async with engine.connect() as conn:
            await conn.execute(
                text(
                    "CREATE TEMP TABLE vulnerabilities "
                    "(LIKE public.vulnerabilities INCLUDING ALL) ON COMMIT DROP"
                )
            )
            await conn.execute(
                insert(Vulnerability).values(
                    title="Mail gateway",
                    canonical_summary="service patch",
                    normalization_key="sample",
                )
            )

            def query(term):
                return select(Vulnerability.title).where(feed_search("words:" + term, "postgresql"))

            assert await conn.scalar(query("patch MAIL")) == "Mail gateway"
            assert await conn.scalar(query("mail pat")) is None
            await conn.execute(text("SET LOCAL enable_seqscan=off"))
            sql = str(
                query("patch mail").compile(
                    dialect=conn.dialect, compile_kwargs={"literal_binds": True}
                )
            )
            plan = await conn.execute(text("EXPLAIN " + sql))
            assert "Bitmap Index Scan" in " ".join(plan.scalars())
    finally:
        await engine.dispose()
