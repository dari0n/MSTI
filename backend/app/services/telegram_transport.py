"""Outbound Telegram delivery. Only the VPS publisher receives a proxy URL."""

import asyncio
from urllib.parse import urlsplit

from aiogram import Bot
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.exceptions import TelegramAPIError, TelegramNetworkError, TelegramUnauthorizedError
from aiogram.utils.token import TokenValidationError

from app.core.config import Settings


class ProxySession(AiohttpSession):
    async def make_request(self, bot, method, timeout=None):  # noqa: ASYNC109 - aiogram API
        # aiohttp-socks has its own exceptions outside aiohttp.ClientError.
        from aiohttp_socks import ProxyConnectionError, ProxyError, ProxyTimeoutError

        try:
            return await super().make_request(bot, method, timeout)
        except ProxyTimeoutError:
            raise TelegramNetworkError(method, "Proxy timeout") from None
        except (ProxyConnectionError, ProxyError, TelegramNetworkError) as exc:
            message = "Proxy timeout" if "timeout" in str(exc).lower() else "Telegram proxy failed"
            raise TelegramNetworkError(method, message) from None


def delivery_bot(settings: Settings) -> Bot:
    if not settings.telegram_bot_token:
        raise RuntimeError("MAILSEC_TELEGRAM_BOT_TOKEN is not configured")
    proxy = settings.telegram_proxy
    if not proxy:
        return Bot(token=settings.telegram_bot_token)
    try:
        url = urlsplit(proxy)
        if (
            url.scheme not in {"http", "socks5"}
            or not url.hostname
            or not url.port
            or url.path not in ("", "/")
            or url.query
            or url.fragment
            or any(char.isspace() for char in proxy)
        ):
            raise ValueError
        session = ProxySession(proxy=proxy)
    except (ValueError, RuntimeError, ImportError):
        raise RuntimeError("Invalid Telegram proxy or missing aiohttp-socks") from None
    return Bot(token=settings.telegram_bot_token, session=session)


async def check_delivery(settings: Settings) -> int:
    """Use the same client as the publisher, without sending any message."""
    print("Telegram ·", "прокси" if settings.telegram_proxy else "напрямую")
    try:
        bot = delivery_bot(settings)
        async with bot:
            async with asyncio.timeout(15):
                identity = await bot.get_me()
    except (TelegramUnauthorizedError, TokenValidationError):
        print("Ошибка авторизации бота")
    except RuntimeError:
        print("Проверьте токен, формат прокси и сборку publisher")
    except (TelegramAPIError, TimeoutError, OSError):
        print("Нет ответа Bot API. Проверьте доступ к api.telegram.org:443 и настройки прокси")
    else:
        print("Bot API доступен · @" + identity.username)
        return 0
    return 1
