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
async def test_postgresql_search_indexes():
    from sqlalchemy import insert, select

    from app.models.intelligence import CVERecord, Vulnerability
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
                text(
                    "CREATE TEMP TABLE cve_records "
                    "(LIKE public.cve_records INCLUDING ALL) ON COMMIT DROP"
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
            vid = await conn.scalar(select(Vulnerability.id))
            await conn.execute(
                insert(CVERecord).values(vulnerability_id=vid, cve_id="CVE-2099-1111")
            )

            def fragment(term):
                return select(Vulnerability.title).where(feed_search(term, "postgresql"))

            for term in ["2099-111", "GATE", "patch", "ampl"]:
                assert (await conn.execute(fragment(term))).scalars().all() == ["Mail gateway"]
            for term in ["%", "_", "2099-222"]:
                assert await conn.scalar(fragment(term)) is None

            # On one row a sequential scan is cheaper. Check index eligibility only.
            await conn.execute(text("SET LOCAL enable_seqscan=off"))
            for statement, minimum in [(query("patch mail"), 1), (fragment("gateway"), 4)]:
                sql = str(
                    statement.compile(dialect=conn.dialect, compile_kwargs={"literal_binds": True})
                )
                plan = await conn.execute(text("EXPLAIN " + sql))
                explanation = " ".join(plan.scalars())
                assert explanation.count("Bitmap Index Scan") >= minimum, explanation
    finally:
        await engine.dispose()
