from typing import Annotated
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from app.api.deps import DB, require_permission
from app.core import permissions
from app.core.errors import AppError
from app.models.system import SystemSetting
from app.schemas.system import SettingsOut, SettingsUpdate
from app.services.audit import add_audit
from app.services.auth import AuthContext
from app.services.telegram_schedule import QuietHours

router = APIRouter(prefix="/settings", tags=["Settings"])
SettingsRead = Annotated[AuthContext, Depends(require_permission(permissions.SETTINGS_READ))]
SettingsWrite = Annotated[AuthContext, Depends(require_permission(permissions.SETTINGS_WRITE))]

ALLOWED_SETTINGS = {
    "telegram.quiet_hours": dict,
    "telegram.auto_first": bool,
    "telegram.publishing_enabled": bool,
    "system.timezone": str,
    "news.language": str,
}
DEFAULTS = {
    "telegram.quiet_hours": QuietHours().model_dump(),
    "telegram.auto_first": False,
    "telegram.publishing_enabled": True,
    "system.timezone": "Europe/Amsterdam",
    "news.language": "ru",
}


async def settings_response(db: DB, request: Request) -> SettingsOut:
    result = await db.execute(select(SystemSetting).where(SystemSetting.is_secret.is_(False)))
    settings = list(result.scalars().all())
    values = dict(DEFAULTS)
    values.update({setting.key: setting.value for setting in settings})
    return SettingsOut(
        values=values,
        secret_metadata={
            "telegram_bot_token": {
                "is_configured": bool(request.app.state.settings.telegram_bot_token)
            }
        },
        resource_version=max((setting.version for setting in settings), default=1),
    )


@router.get("", response_model=SettingsOut)
async def get_settings_route(request: Request, db: DB, _: SettingsRead):
    return await settings_response(db, request)


@router.patch("", response_model=SettingsOut)
async def update_settings_route(
    payload: SettingsUpdate, request: Request, db: DB, context: SettingsWrite
):
    for key, value in payload.values.items():
        if key not in ALLOWED_SETTINGS or type(value) is not ALLOWED_SETTINGS[key]:
            raise AppError(
                422, "INVALID_SETTING", "Invalid setting", f"Unsupported key or value type: {key}"
            )
    for key, value in payload.values.items():
        try:
            if key == "system.timezone":
                ZoneInfo(value)
            if key == "telegram.quiet_hours":
                value = QuietHours.model_validate(value).model_dump()
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise AppError(
                422,
                "INVALID_SCHEDULE",
                "Invalid schedule",
                "Проверьте часовой пояс и границы тихих часов.",
            ) from exc
        setting = await db.scalar(
            select(SystemSetting).where(SystemSetting.key == key).with_for_update()
        )
        before = setting.value if setting else DEFAULTS.get(key)
        if setting is None:
            setting = SystemSetting(key=key, value=value, is_secret=False)
            db.add(setting)
        setting.value = value
        setting.version = (setting.version or 0) + 1
        await add_audit(
            db,
            actor_user_id=context.user.id,
            action="settings.update",
            target_type="system_setting",
            target_id=key,
            before={"value": before},
            after={"value": value},
            reason=payload.reason,
        )
    await db.commit()
    return await settings_response(db, request)
