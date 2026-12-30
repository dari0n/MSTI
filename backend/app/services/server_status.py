"""Read-only operational metrics. No payloads, host names or connection strings."""

import asyncio
import os
import shutil
from datetime import timedelta
from pathlib import Path
from time import monotonic

from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import func, or_, select

from app.models.base import utcnow
from app.models.intelligence import Source, SourceHealth
from app.models.telegram import Publication
from app.services.chats import publishing_globally_enabled
from app.services.intelligence_publications import auto_first_enabled
from app.services.telegram_schedule import schedule

START = monotonic()
TTL = 86400
PULSES = {"mailsec.sources.dispatch": "celery", "mailsec.publication.dispatch": "publications"}


def resources():
    disk = shutil.disk_usage("/")
    memory = None
    try:
        info = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        memory = {key: int(info[key].split()[0]) * 1024 for key in ("MemAvailable", "MemTotal")}
    except (OSError, ValueError, KeyError, IndexError):
        pass
    return {
        "disk_free": disk.free,
        "disk_total": disk.total,
        "memory": memory,
        "load": os.getloadavg(),
        "cpus": os.cpu_count(),
        "uptime": int(monotonic() - START),
    }


async def broker_status(url):
    try:
        async with asyncio.timeout(1.5), Redis.from_url(url, socket_connect_timeout=1) as client:
            pipe = client.pipeline(transaction=False)
            for queue in PULSES.values():
                pipe.llen(queue).ttl("msti:pulse:" + queue)
            values = await pipe.execute()
            return {
                queue: {"waiting": depth, "age": TTL - ttl if ttl >= 0 else None}
                for queue, depth, ttl in zip(
                    PULSES.values(), values[::2], values[1::2], strict=True
                )
            }
    except (RedisError, OSError, ValueError):
        return None


async def server_status(db, settings):
    now = utcnow()
    h = SourceHealth
    sources = (
        (
            await db.execute(
                select(
                    func.count(Source.id).label("enabled"),
                    func.count().filter(h.status == "RUNNING").label("running"),
                    func.count().filter(h.status == "ERROR").label("errors"),
                    func.count()
                    .filter(
                        h.status == "RUNNING",
                        or_(
                            h.last_started_at.is_(None),
                            h.last_started_at < now - timedelta(minutes=10),
                        ),
                    )
                    .label("stalled"),
                    func.max(h.last_success_at).label("last_success"),
                )
                .select_from(Source)
                .outerjoin(Source.health)
                .where(Source.enabled.is_(True))
            )
        )
        .mappings()
        .one()
    )
    p = Publication
    pending = p.status.in_(("PENDING", "RETRY_SCHEDULED"))
    recent = p.updated_at >= now - timedelta(days=1)
    delivery = (
        (
            await db.execute(
                select(
                    func.count().filter(pending).label("pending"),
                    func.count()
                    .filter(pending, or_(p.next_attempt_at.is_(None), p.next_attempt_at <= now))
                    .label("due"),
                    func.count().filter(p.status == "SENDING").label("sending"),
                    func.count().filter(p.status == "UNKNOWN").label("unknown"),
                    func.count().filter(p.status == "FAILED", recent).label("failed"),
                    func.count()
                    .filter(p.status == "SENT", p.sent_at >= now - timedelta(days=1))
                    .label("sent"),
                ).where(
                    or_(
                        pending,
                        p.status.in_(("UNKNOWN", "SENDING")),
                        recent,
                        p.sent_at >= now - timedelta(days=1),
                    )
                )
            )
        )
        .mappings()
        .one()
    )
    _, quiet = await schedule(db, now)
    return {
        "as_of": now,
        "sources": dict(sources),
        "delivery": dict(delivery),
        "configured": bool(settings.telegram_bot_token),
        "quiet": quiet,
        "publishing": await publishing_globally_enabled(db),
        "auto": await auto_first_enabled(db),
        "resources": await asyncio.to_thread(resources),
        "queues": await broker_status(settings.redis_url),
    }
