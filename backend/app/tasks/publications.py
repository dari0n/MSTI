from app.core.config import get_settings
from app.tasks.celery_app import celery_app

settings = get_settings()


@celery_app.task(name="mailsec.publication.deliver")
def deliver_publication_task(publication_id: str) -> str:
    import asyncio

    from app.core.database import build_engine, build_sessionmaker
    from app.services.publisher import deliver_publication

    async def run() -> str:
        engine = build_engine(settings)
        sessionmaker = build_sessionmaker(engine)
        try:
            async with sessionmaker() as db:
                publication = await deliver_publication(db, settings, publication_id)
                return publication.status
        finally:
            await engine.dispose()

    return asyncio.run(run())


@celery_app.task(name="mailsec.publication.dispatch")
def dispatch_pending_task() -> int:
    import asyncio

    from app.core.database import build_engine, build_sessionmaker
    from app.services.publisher import dispatch_pending

    async def run() -> int:
        engine = build_engine(settings)
        sessionmaker = build_sessionmaker(engine)
        try:
            async with sessionmaker() as db:
                return await dispatch_pending(db, settings)
        finally:
            await engine.dispose()

    return asyncio.run(run())
