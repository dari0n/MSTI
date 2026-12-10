from fastapi import APIRouter

from app.api.routes import audit, auth, chats, dashboard, settings, system

router = APIRouter()
router.include_router(auth.router)
router.include_router(dashboard.router)
router.include_router(chats.router)
router.include_router(audit.router)
router.include_router(settings.router)
router.include_router(system.router)
