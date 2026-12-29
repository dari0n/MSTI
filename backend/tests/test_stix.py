import json
from uuid import uuid4

import pytest
from sqlalchemy import func, select

from app.connectors.builtin import CISAConnector
from app.connectors.stix import parse_bundle
from app.core.errors import AppError
from app.models.intelligence import Source, Vulnerability
from app.models.telegram import Publication
from app.services.intelligence import ingest_record

ROOT = "/api/v1/stix"
IMPORT = ROOT + "/import"
LIST = ROOT + "/reports"
DATE = "2026-01-01T00:00:00.000Z"


def obj(kind, **kwargs):
    return dict(
        type=kind,
        id=f"{kind}--{uuid4()}",
        spec_version="2.1",
        created=DATE,
        modified=DATE,
        **kwargs,
    )


def bundle(*objects):
    return dict(type="bundle", id=f"bundle--{uuid4()}", objects=list(objects))


def report():
    return obj(
        "report", name="Microsoft Exchange", published=DATE, object_refs=[f"indicator--{uuid4()}"]
    )


@pytest.mark.parametrize(
    "invalid",
    [
        {"confidence": True},
        {"confidence": 101},
        {"spec_version": "2.0"},
        {"object_marking_refs": ["private"]},
        {"granular_markings": [{}]},
        {"name": ""},
        {"modified": "2025-01-01T00:00:00Z"},
        {"object_refs": []},
        {"id": "report--bad"},
        {"published": "2026-01-01"},
        {"external_references": [None]},
    ],
)
def test_invalid(invalid):
    with pytest.raises(AppError):
        parse_bundle(json.dumps(bundle(report() | invalid)).encode())


def test_vulnerability_only():
    entry = obj(
        "vulnerability",
        name="Issue",
        external_references=[{"source_name": "cve", "external_id": "CVE-2024-3094"}],
    )
    assert parse_bundle(json.dumps(bundle(entry)).encode())[0][3]["cves"] == ["CVE-2024-3094"]


async def test_access(client, admin_auth):
    assert (await client.get(LIST)).status_code == 200
    assert (await client.post(IMPORT, json=bundle(report()))).status_code == 403
    assert (await client.post(IMPORT, headers=admin_auth, content=b"bad")).status_code == 415
    h = {**admin_auth, "Content-Type": "application/stix+json"}
    assert (await client.post(IMPORT, headers=h, content=b" " * 1048577)).status_code == 413
    assert (await client.post(IMPORT, headers=h, content=b'{"a":1,"a":2}')).status_code == 422


async def test_no_session(client):
    assert (await client.get(LIST)).status_code == 401


async def test_lifecycle(client, admin_auth, app):
    row = report()
    payload = bundle(row)

    async def send():
        res = await client.post(IMPORT, json=payload, headers=admin_auth)
        assert res.status_code == 200, res.text
        return res.json()

    assert (await send())["created"] == 1
    assert (await send())["ignored"] == 1
    initial = (await client.get(LIST)).json()["items"][0]
    assert initial["products"] == ["Exchange"] and not initial["matches"]
    url = LIST + "/" + row["id"] + "/review"
    params = {"modified": initial["modified"]}
    assert (await client.post(url, params=params, headers=admin_auth)).status_code == 200
    assert (await client.get(LIST)).json()["total"] == 0
    assert (await client.get(LIST + "?pending=false")).json()["items"][0]["reviewed"]
    row.update(modified="2026-02-01T00:00:00Z", description="Zimbra")
    assert (await send())["updated"] == 1
    assert (await client.get(LIST)).json()["total"] == 1
    assert (await client.post(url, params=params, headers=admin_auth)).status_code == 409
    row.update(modified="2026-03-01T00:00:00Z", revoked=True)
    assert (await send())["revoked"] == 1
    assert (await client.get(LIST + "?pending=false")).json()["total"] == 0
    row.update(modified="2026-04-01T00:00:00Z", revoked=False)
    assert (await send())["ignored"] == 1
    async with app.state.sessionmaker() as db:
        for model in [Publication, Vulnerability]:
            assert not await db.scalar(select(func.count()).select_from(model))


async def test_evidence(client, admin_auth, app):
    identity = obj("identity", name="Test Lab")
    vuln = obj("vulnerability", name="CVE-2024-3094")
    row = report() | {
        "object_refs": [vuln["id"]],
        "created_by_ref": identity["id"],
        "confidence": 0,
    }
    res = await client.post(IMPORT, json=bundle(row, identity, vuln), headers=admin_auth)
    assert res.status_code == 200
    item = (await client.get(LIST)).json()["items"][0]
    assert item["confidence"] == 0 and item["author"] == "Test Lab"
    assert not item["matches"][0]["kev"]
    async with app.state.sessionmaker() as db:
        src = Source(name="KEV", type="CISA_KEV", base_url="https://example.org")
        db.add(src)
        await db.flush()
        await ingest_record(db, src, CISAConnector().normalize({"cveID": "CVE-2024-3094"}))
        await db.commit()
    match = (await client.get(LIST)).json()["items"][0]["matches"][0]
    evidence = (await client.get(LIST)).json()["items"][0]["evidence"]
    assert evidence[0]["url"].startswith("https://www.cisa.gov/")
    assert evidence[0]["cve"] == match["id"]
    from app.models.intelligence import SourceItem

    async with app.state.sessionmaker() as db:
        item = await db.scalar(select(SourceItem))
        item.canonical_url = None
        await db.commit()
    assert not (await client.get(LIST)).json()["items"][0]["evidence"]
    assert (await client.get(LIST + "?scope=no_cve")).json()["total"] == 0
    assert match == {"id": "CVE-2024-3094", "sources": ["CISA_KEV"], "kev": True}


async def test_atomic(client, admin_auth):
    row = report()
    await client.post(IMPORT, json=bundle(row), headers=admin_auth)
    row["name"] = "changed"
    res = await client.post(IMPORT, json=bundle(report(), row), headers=admin_auth)
    assert res.status_code == 409
    assert (await client.get(LIST)).json()["total"] == 1


async def test_insufficient_permission(client, app):
    from types import SimpleNamespace

    from app.api.deps import get_current_auth

    app.dependency_overrides[get_current_auth] = lambda: SimpleNamespace(
        permissions={"source:read"}
    )
    try:
        assert (await client.get(LIST)).status_code == 403
    finally:
        del app.dependency_overrides[get_current_auth]


async def test_paging(client, admin_auth):
    rows = [report() for _ in range(11)]
    response = await client.post(IMPORT, headers=admin_auth, json=bundle(*rows))
    assert response.json()["created"] == 11
    first = (await client.get(LIST)).json()
    second = (await client.get(LIST + "?offset=10")).json()
    assert first["total"] == 11 and len(first["items"]) == 10
    assert len(second["items"]) == 1
    assert second["items"][0]["id"] not in {r["id"] for r in first["items"]}


def test_demo():
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "docs/examples/stix-demo.json"
    rows = parse_bundle(path.read_bytes())
    assert rows[0][3]["cves"] == ["CVE-2024-3094"]
    assert rows[1][3]["products"] == ["Outlook"]
    assert rows[1][3]["confidence"] is None


async def test_citations_filters_and_upgrade(client, admin_auth):
    row = report()
    assert (await client.post(IMPORT, json=bundle(row), headers=admin_auth)).json()["created"] == 1
    row["external_references"] = [
        dict(source_name="Lab", url=url)
        for url in [
            "http://test.ONION./x",
            "http://test.ONION./x",
            "https://example.org/a.onion",
            "javascript:alert(1)",
        ]
    ]
    assert (await client.post(IMPORT, json=bundle(row), headers=admin_auth)).json()["updated"] == 1
    items = (await client.get(LIST + "?scope=onion")).json()["items"]
    assert [r["onion"] for r in items[0]["references"]] == [True, False]
    assert (await client.get(LIST + "?scope=no_cve")).json()["total"] == 1
    row["external_references"].pop(0)
    row["external_references"].pop(0)
    assert (await client.post(IMPORT, json=bundle(row), headers=admin_auth)).status_code == 409


def test_publication_links():
    from app.services.references import publication_links

    assert publication_links(
        [
            "http://test.onion",
            "https://a.org/?q=.onion",
            "https://x.onion@evil.org",
            "https://a.org:99999",
            "https://a.org/\n",
            None,
            "http://[",
            "file:///etc",
        ]
    ) == ["🧅 Onion-ссылка · http://test.onion", "https://a.org/?q=.onion"]


async def test_signal_decisions_and_notices(client, admin_auth, app):
    from app.models.telegram import TelegramChat, TelegramChatSettings
    from app.services.publisher import deliver_publication

    async with app.state.sessionmaker() as db:
        for i in range(2):
            db.add(
                TelegramChat(
                    title="test",
                    telegram_chat_id=-100 - i,
                    enabled=True,
                    settings=TelegramChatSettings(
                        signal_alerts=bool(i), publication_mode="AUTOMATIC"
                    ),
                )
            )
        await db.commit()
    row = report()
    for _ in range(2):
        assert (await client.post(IMPORT, json=bundle(row), headers=admin_auth)).status_code == 200
    record = (await client.get(LIST + "?early=true")).json()["items"][0]
    assert record["decision"] == "unknown"
    path = LIST + "/" + row["id"] + "/decision"
    params = dict(modified=record["modified"], revision=1, decision="confirmed")
    assert (await client.post(path, params=params, headers=admin_auth)).json()["revision"] == 2
    assert (await client.post(path, params=params, headers=admin_auth)).status_code == 409
    assert (await client.get(LIST + "?decision=confirmed")).json()["total"] == 1
    assert (
        await client.post(path, params=params | dict(decision="invalid"), headers=admin_auth)
    ).status_code == 422
    async with app.state.sessionmaker() as db:
        notices = (await db.scalars(select(Publication))).all()
        assert len(notices) == 2
        assert all(
            "Exchange" not in str(n.payload) and row["id"] not in str(n.payload) for n in notices
        )
        notices[0].chat.settings.signal_alerts = False
        await db.commit()
        assert (
            await deliver_publication(db, app.state.settings, notices[0].id, bot=object())
        ).status == "BLOCKED"
    row["modified"] = "2026-02-01T00:00:00.000Z"
    assert (await client.post(IMPORT, json=bundle(row), headers=admin_auth)).json()["updated"] == 1
    current = (await client.get(LIST)).json()["items"][0]
    assert current["first_import"] == record["first_import"]
    assert current["decision"] == "unknown" and current["revision"] == 3


async def test_signal_suggestions_and_fixes(client, admin_auth, app):
    from sqlalchemy import update

    from app.models.intelligence import AffectedProduct

    async with app.state.sessionmaker() as db:
        src = Source(name="CISA", type="CISA_KEV", base_url="https://example.org")
        db.add(src)
        await db.flush()
        for suffix, version in [(1, "2.10"), (2, "2.11")]:
            await ingest_record(
                db,
                src,
                CISAConnector().normalize(
                    dict(
                        cveID=f"CVE-2025-111{suffix}",
                        product="Postfix",
                        shortDescription="Postfix " + version + " address parsing",
                    )
                ),
            )
        await db.execute(update(AffectedProduct).values(patch_status="PATCH_AVAILABLE"))
        await db.commit()
    signal = report() | dict(name="Postfix 2.10 address parsing")
    known = report() | dict(name="CVE-2025-1111")
    assert (await client.post(IMPORT, json=bundle(signal, known), headers=admin_auth)).json()[
        "created"
    ] == 2
    results = {r["id"]: r for r in (await client.get(LIST + "?early=true")).json()["items"]}
    found = results[signal["id"]]
    assert not found["matches"]
    assert [v["id"] for v in found["suggestions"]] == ["CVE-2025-1111"]
    assert results[known["id"]]["fixes"]["CVE-2025-1111"][0]["product"] == "Postfix"


async def test_repeated_review_and_non_notifying_decision(client, admin_auth):
    entry = report()
    path = LIST + "/" + entry["id"]
    params = {"modified": DATE, "decision": "investigate", "revision": 1}
    assert (
        await client.post(path + "/decision", params=params, headers=admin_auth)
    ).status_code == 404
    res = await client.post(IMPORT, json=bundle(entry, obj("indicator")), headers=admin_auth)
    assert res.json()["created"] == 1
    for revision in (1, 2):
        res = await client.post(
            path + "/decision", params=params | {"revision": revision}, headers=admin_auth
        )
        assert res.json() == {"revision": 2, "decision": "investigate"}
        res = await client.post(path + "/review", params={"modified": DATE}, headers=admin_auth)
        assert res.json() == {"reviewed": True}


async def test_concurrent_bundle_conflict(client, admin_auth, monkeypatch):
    from unittest.mock import AsyncMock

    from sqlalchemy.exc import IntegrityError

    from app.api.routes import stix

    monkeypatch.setattr(
        stix,
        "add_audit",
        AsyncMock(side_effect=IntegrityError("insert", {}, Exception("duplicate"))),
    )
    res = await client.post(IMPORT, json=bundle(report()), headers=admin_auth)
    assert res.status_code == 409
    assert (await client.get(LIST)).json()["total"] == 0
