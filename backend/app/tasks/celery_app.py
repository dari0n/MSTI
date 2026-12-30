from celery import Celery
from celery.schedules import timedelta
from celery.signals import task_success
from redis import Redis
from redis.exceptions import RedisError

from app.core.config import get_settings
from app.services.server_status import PULSES, TTL

settings = get_settings()
celery_app = Celery("mailsec", broker=settings.redis_url, backend=settings.redis_url)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_routes={
        "mailsec.publication.deliver": {"queue": "publications"},
        "mailsec.publication.dispatch": {"queue": "publications"},
        "mailsec.sources.dispatch": {"queue": "celery"},
    },
    beat_schedule={
        "dispatch-pending-publications": {
            "task": "mailsec.publication.dispatch",
            "schedule": timedelta(seconds=5),
            "options": {"expires": 10},
        },
        "dispatch-due-sources": {
            "task": "mailsec.sources.dispatch",
            "schedule": timedelta(seconds=30),
            "options": {"expires": 60},
        },
    },
    imports=("app.tasks.publications", "app.tasks.sources"),
)


@task_success.connect
def record_dispatch(sender, **kwargs):
    # Only completed dispatch cycles count, including idle ones.
    queue = PULSES.get(sender.name)
    if queue:
        try:
            with Redis.from_url(
                settings.redis_url, socket_timeout=1, socket_connect_timeout=1
            ) as db:
                db.set("msti:pulse:" + queue, "ok", ex=TTL)
        except (RedisError, OSError, ValueError):
            # Diagnostics must never cause a completed task to be retried.
            pass
