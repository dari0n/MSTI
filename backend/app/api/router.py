from fastapi import APIRouter

from app.api.routes import (
    audit,
    auth,
    chats,
    dashboard,
    intelligence,
    moderation,
    settings,
    stix,
    system,
    users,
)

router = APIRouter()
router.include_router(auth.router)
router.include_router(dashboard.router)
router.include_router(chats.router)
router.include_router(audit.router)
router.include_router(settings.router)
router.include_router(intelligence.router)
router.include_router(moderation.router)
router.include_router(users.router)
router.include_router(system.router)
router.include_router(stix.router)
