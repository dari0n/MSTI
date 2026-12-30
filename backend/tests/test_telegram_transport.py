import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiogram import Bot
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.exceptions import TelegramNetworkError
from aiogram.methods import GetMe

from app.core.config import Settings
from app.services.telegram_transport import ProxySession, check_delivery, delivery_bot


def config(proxy=""):
    return Settings(_env_file=None, telegram_bot_token="123:dummy", telegram_proxy=proxy)


@pytest.mark.parametrize(
    "bad",
    [
        "t.me/proxy",
        "http://proxy:0",
        "http://proxy:8080/x",
        "http://name:secret@host:8080/?x",
        "socks5://bad host:12",
        "http://:123",
        "http://[bad",
    ],
)
def test_bad_proxy_never_falls_back(bad):
    with pytest.raises(RuntimeError, match="Invalid Telegram proxy") as error:
        delivery_bot(config(bad))
    assert bad not in str(error.value)


async def test_telegram_check(monkeypatch, capsys):
    settings = config()
    assert type(delivery_bot(settings).session) is AiohttpSession
    assert await check_delivery(settings.model_copy(update={"telegram_bot_token": None})) == 1
    assert await check_delivery(settings.model_copy(update={"telegram_bot_token": "invalid"})) == 1
    get = AsyncMock(side_effect=[TimeoutError("hidden"), SimpleNamespace(username="sample")])
    monkeypatch.setattr(Bot, "get_me", get)
    assert await check_delivery(settings) == 1
    assert await check_delivery(settings) == 0
    output = capsys.readouterr().out
    assert "@sample" in output and "hidden" not in output and "dummy" not in output


async def test_telegram_proxy(monkeypatch):
    class ConnectionFailure(Exception):
        pass

    class Failure(Exception):
        pass

    class Slow(Exception):
        pass

    monkeypatch.setitem(
        sys.modules,
        "aiohttp_socks",
        SimpleNamespace(
            ProxyConnectionError=ConnectionFailure, ProxyError=Failure, ProxyTimeoutError=Slow
        ),
    )
    monkeypatch.setattr(
        AiohttpSession,
        "_setup_proxy_connector",
        lambda session, proxy: setattr(session, "_proxy", proxy),
    )
    for scheme in ("socks5", "http"):
        proxy = scheme + "://user:secret@proxy.invalid:3128"
        settings = config(proxy)
        assert "secret@" not in repr(settings) and "telegram_proxy" not in settings.model_dump()
        bot = delivery_bot(settings)
        assert isinstance(bot.session, ProxySession)
        assert bot.session.proxy == proxy
    method = GetMe()
    request = AsyncMock(
        side_effect=[
            "ok",
            Slow(),
            Failure("secret"),
            ConnectionFailure(),
            TelegramNetworkError(method, "timeout secret"),
        ]
    )
    monkeypatch.setattr(AiohttpSession, "make_request", request)
    assert await bot.session.make_request(bot, method) == "ok"
    for expected in ["timeout", "failed", "failed", "timeout"]:
        with pytest.raises(TelegramNetworkError, match=expected) as exc:
            await bot.session.make_request(bot, method)
        assert "secret" not in str(exc.value)
    assert request.await_count == 5
