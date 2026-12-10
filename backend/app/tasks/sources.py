from app.core.config import get_settings
from app.tasks.celery_app import celery_app

settings = get_settings()


@celery_app.task(name="mailsec.sources.dispatch")
def dispatch_sources_task() -> int:
    import asyncio

    from app.core.database import build_engine, build_sessionmaker
    from app.services.intelligence import dispatch_due_sources

    async def run() -> int:
        engine = build_engine(settings)
        sessionmaker = build_sessionmaker(engine)
        try:
            async with sessionmaker() as db:
                return await dispatch_due_sources(db, settings)
        finally:
            await engine.dispose()

    return asyncio.run(run())
