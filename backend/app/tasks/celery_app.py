from celery import Celery
from celery.schedules import timedelta

from app.core.config import get_settings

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
        },
        "dispatch-due-sources": {
            "task": "mailsec.sources.dispatch",
            "schedule": timedelta(seconds=30),
        },
    },
    imports=("app.tasks.publications", "app.tasks.sources"),
)
