from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.core import database
from app.services import intelligence, publisher
from app.tasks import publications, sources


@pytest.mark.parametrize("failure", [True, False])
@pytest.mark.parametrize(
    ("task", "module", "function", "args"),
    [
        (sources.dispatch_sources_task, intelligence, "dispatch_due_sources", ()),
        (publications.dispatch_pending_task, publisher, "dispatch_pending", ()),
        (publications.deliver_publication_task, publisher, "deliver_publication", ("p1",)),
    ],
)
def test_worker_cleanup(monkeypatch, task, module, function, args, failure):
    engine = SimpleNamespace(dispose=AsyncMock())
    session = MagicMock()
    monkeypatch.setattr(database, "build_engine", lambda settings: engine)
    monkeypatch.setattr(database, "build_sessionmaker", lambda engine: lambda: session)
    service = AsyncMock(return_value=SimpleNamespace(status="SENT") if args else 3)
    monkeypatch.setattr(module, function, service)
    if failure:
        service.side_effect = RuntimeError("service failure")
        with pytest.raises(RuntimeError, match="service failure"):
            task.run(*args)
    else:
        assert task.run(*args) == ("SENT" if args else 3)
    settings = sources.settings if module is intelligence else publications.settings
    service.assert_awaited_once_with(session.__aenter__.return_value, settings, *args)
    session.__aexit__.assert_awaited_once()
    engine.dispose.assert_awaited_once_with()
