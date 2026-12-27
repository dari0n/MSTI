"""Opt-in local load test. Run MSTI_LOAD=1 python -m pytest -s tests/test_load.py."""

import asyncio
import math
import os
import statistics
import sys
import time
from uuid import uuid4

import pytest
from sqlalchemy import event

from app.models.intelligence import Source

pytestmark = pytest.mark.skipif(os.getenv("MSTI_LOAD") != "1", reason="local load test")


async def seed(app, size):
    async with app.state.sessionmaker() as db:
        source = Source(id=uuid4(), type="NVD_CVE", name="Fixture", base_url="https://example.org")
        db.add(source)
        await db.commit()
        sid = source.id.hex
    async with app.state.engine.begin() as conn:
        assert conn.dialect.name == "sqlite"
        run = conn.exec_driver_sql
        await run(
            """CREATE TEMP TABLE fixture AS
        WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<?)
        SELECT n, printf('%032x',n) id, printf('CVE-2099-%06d',n) code,
        datetime('now','-'||n||' minutes') stamp FROM seq""",
            (size,),
        )
        await run("""INSERT INTO vulnerabilities
        (id,normalization_key,record_type,title,canonical_summary,categories,version,created_at,updated_at,
        first_seen_at,last_seen_at)
        SELECT id,code,'CVE',code||' advisory','Example report '||n,'[]',2,stamp,stamp,stamp,stamp
        FROM fixture
        """)
        await run("""INSERT INTO cve_records
        (id,vulnerability_id,cve_id,cvss_score,cwe_ids,created_at,updated_at)
        SELECT id,id,code,(n%101)/10.0,'[]',stamp,stamp FROM fixture
        """)
        await run(
            """INSERT INTO source_items
        (id,source_id,external_id,canonical_url,content_hash,language,raw_payload,content_text,fetched_at,
        created_at,updated_at)
        SELECT id,?,code,'https://example.org/'||code,id,'en','{}','',stamp,stamp,stamp FROM fixture
        """,
            (sid,),
        )
        await run("""INSERT INTO vulnerability_sources
        (id,vulnerability_id,source_item_id,extraction_method,confidence,created_at)
        SELECT id,id,id,'CONNECTOR',1,stamp FROM fixture
        """)
        await run("""INSERT INTO vulnerability_tags
        SELECT id,'manual',CASE WHEN n%5=0 THEN 'exchange' ELSE 'smtp' END,
        CASE WHEN n%5=0 THEN 'Exchange' ELSE 'SMTP' END FROM fixture""")
        await run(
            """INSERT INTO vulnerability_favorites
        SELECT ?,id,1 FROM fixture WHERE n%100=0""",
            (app.state.test_admin["id"].hex,),
        )
        await run("DROP TABLE fixture")
        await run("ANALYZE")


async def test_feed_load(app, client, admin_auth):
    import resource

    size = int(os.getenv("MSTI_ROWS", "100000"))
    assert size in (100000, 1000000)
    await seed(app, size)
    rounds = int(os.getenv("MSTI_ROUNDS", "10"))
    statements = 0

    @event.listens_for(app.state.engine.sync_engine, "before_cursor_execute")
    def count(*args):
        nonlocal statements
        statements += 1

    async def request(params, total):
        start = time.perf_counter()
        response = await client.get("/api/v1/vulnerabilities", params=params)
        elapsed = (time.perf_counter() - start) * 1000
        assert response.status_code == 200, response.text[:200]
        body = response.json()
        assert body["total"] == total
        assert len(body["items"]) == min(total, params.get("limit", 50))
        assert all(item["source_links"] and item["tags"] for item in body["items"])
        return elapsed

    cases = [
        ("first", {}, size),
        ("deep", {"offset": size - 50}, size),
        ("tag", {"tag": "Exchange"}, size // 5),
        ("search", {"q": "2099-099999"}, 1),
        ("favorites", {"view": "favorites"}, size // 100),
        ("large", {"limit": 200}, size),
        ("exact", {"q": "=CVE-2099-099999"}, 1),
        ("words", {"q": "words:report 099999"}, 1),
    ]
    for name, params, total in cases:
        await request(params, total)
        statements = 0
        samples = [await request(params, total) for _ in range(rounds)]
        print(
            name,
            "median_ms",
            round(statistics.median(samples), 1),
            "sql",
            statements / rounds,
            flush=True,
        )
    stress = os.getenv("MSTI_STRESS") == "1"
    levels = [(n, False) for n in (1, 4, 8, 16)]
    if stress:
        levels.extend([(32, False), (64, False), (16, True)])
    for parallel, mixed in levels:
        start = time.perf_counter()
        samples = []
        for _ in range(rounds):
            workload = (
                [cases[i] for i in [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 4]]
                if mixed
                else [cases[0]] * parallel
            )
            samples.extend(
                await asyncio.gather(*(request(params, total) for _, params, total in workload))
            )
        duration = time.perf_counter() - start
        print(
            "mixed" if mixed else "clients",
            parallel,
            "rps",
            round(len(samples) / duration, 2),
            "p95_ms",
            round(sorted(samples)[math.ceil(0.95 * len(samples)) - 1], 1),
            flush=True,
        )
    timings = []
    for _ in range(rounds):
        start = time.perf_counter()
        response = await client.get("/api/v1/analytics/heatmap?days=30")
        timings.append((time.perf_counter() - start) * 1000)
        assert response.status_code == 200
        assert sum(c["count"] for c in response.json()["cells"]) > 40000
    print(
        "heatmap cold_ms",
        round(timings[0], 1),
        "median_ms",
        round(statistics.median(timings[1:] or timings), 1),
    )
    print(
        "peak_MiB",
        round(
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            / (1024**2 if sys.platform == "darwin" else 1024),
            1,
        ),
    )
