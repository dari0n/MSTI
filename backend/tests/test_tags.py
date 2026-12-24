from app.connectors.builtin import CISAConnector
from app.models.intelligence import Source
from app.services.intelligence import ingest_record
from app.services.tag_rules_v1 import product_label

URL = "/api/v1/vulnerabilities"
CAT = "/api/v1/vulnerability-tags"


def test_product_applicability():
    assert product_label("unknown", "cpe:2.3:a:test:mail_server:*", {}, set()) == "mail server"
    assert not product_label("Mail", "", {"vulnerable": False}, set())
    assert not product_label("Mail", "", {}, {"UNAFFECTED"})
    assert not product_label("Mail", "", {"fix_state": "Not affected"}, set())


async def test_shared_tags(app, client, admin_auth):
    async with app.state.sessionmaker() as db:
        src = Source(type="CISA_KEV", name="KEV", base_url="https://example.org")
        db.add(src)
        await db.flush()
        for num in (3094, 3095):
            await ingest_record(
                db,
                src,
                CISAConnector().normalize({"cveID": f"CVE-2024-{num}", "product": "Exchange"}),
            )
        await db.commit()
        feed = (await client.get(URL + "?tag=exchange&limit=1")).json()
        assert feed["total"] == 2
        item = (await client.get(URL + "?q=3094")).json()["items"][0]
        path = URL + "/" + item["id"]
        tags = path + "/tags"
        assert (await client.post(tags, json={"label": "OWA"})).status_code == 403
        for name in ["#Почта  ", "почта", "EXCHANGE"]:
            res = await client.post(tags, json={"label": name}, headers=admin_auth)
            assert res.status_code == 200, res.text
        assert len(res.json()) == 2
        assert (await client.get(path)).json()["tags"] == res.json()
        assert (await client.get(CAT + "?q=EXCH")).json()[0]["count"] == 2
        assert (await client.get(URL + "?tag=Exchange&tag=ПОЧТА")).json()["total"] == 1
        assert (await client.get(URL + "?tag=Exchange&tag=почта&q=3095")).json()["total"] == 0
        assert (await client.get(URL + "?tag=почта&view=favorites")).json()["total"] == 0
        assert (
            await client.put(path + "/favorite?version=" + str(item["version"]), headers=admin_auth)
        ).status_code == 200
        assert (await client.get(URL + "?tag=почта&view=favorites")).json()["total"] == 1
        for _ in range(2):
            response = await client.request(
                "DELETE", tags, json={"label": "exchange"}, headers=admin_auth
            )
            assert response.json()[0] == dict(
                key="exchange", label="Exchange", manual=False, product=True
            )
        await ingest_record(
            db, src, CISAConnector().normalize({"cveID": "CVE-2024-3094", "product": "Mailbox"})
        )
        await db.commit()
        assert (await client.get(URL + "?tag=Exchange")).json()["total"] == 1
        assert (await client.get(URL + "?tag=Mailbox&tag=почта")).json()["total"] == 1
        assert (
            await client.post(tags, json={"label": "###"}, headers=admin_auth)
        ).status_code == 422
        assert (await client.get(URL + "?" + "&".join(["tag=x"] * 9))).status_code == 422


async def test_private_catalog(client):
    assert (await client.get(CAT)).status_code == 401


async def test_readers_cannot_edit_tags(app, client, admin_auth):
    from types import SimpleNamespace
    from uuid import uuid4

    from app.api.deps import get_current_auth
    from app.core.security import hash_token

    reader = SimpleNamespace(
        session=SimpleNamespace(csrf_hash=hash_token(admin_auth["X-CSRF-Token"])),
        user=SimpleNamespace(id=uuid4()),
        permissions={"vulnerability:read"},
    )
    app.dependency_overrides[get_current_auth] = lambda: reader
    try:
        assert (await client.get(CAT)).status_code == 200
        for method in ["POST", "DELETE"]:
            response = await client.request(
                method, f"{URL}/{uuid4()}/tags", headers=admin_auth, json={"label": "OWA"}
            )
            assert response.status_code == 403
    finally:
        del app.dependency_overrides[get_current_auth]
