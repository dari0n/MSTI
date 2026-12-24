from datetime import timedelta
from types import SimpleNamespace

from app.api.deps import get_current_auth
from app.core.security import hash_token
from app.models.base import utcnow
from app.models.intelligence import Vulnerability

URL = "/api/v1/vulnerabilities"


def make_record(index, stamp):
    return Vulnerability(
        record_type="ADVISORY",
        title=f"entry {index}",
        first_seen_at=stamp,
        normalization_key=f"GHSA-entry-{index}",
    )


async def test_return_after_ten_new_entries(app, client, admin_auth):
    now = utcnow()
    async with app.state.sessionmaker() as db:
        old = make_record(0, now - timedelta(hours=12))
        db.add(old)
        await db.commit()
        db.add_all([make_record(n, now - timedelta(minutes=n)) for n in range(1, 11)])
        old.last_seen_at = now
        await db.commit()
        params = {
            "limit": 4,
            "anchor": str(old.id),
            "since": (now - timedelta(hours=10)).isoformat(),
        }
        result = (await client.get(URL, params=params)).json()
        assert result["items"][0]["title"] == "entry 1"
        assert result["position"] == result["new_count"] == 10
        assert result["offset"] == 0
        params["seek"] = "true"
        result = (await client.get(URL, params=params)).json()
        assert result["offset"] == 8
        assert result["items"][2]["id"] == str(old.id)
        params["q"] = "entry 5"
        result = (await client.get(URL, params=params)).json()
        assert result["position"] is None and result["new_count"] == 1
        assert result["total"] == 1


async def test_bulk_changes_are_atomic_and_preserve_unread(app, client, admin_auth):
    async with app.state.sessionmaker() as db:
        a, b = make_record(1, utcnow()), make_record(2, utcnow())
        db.add_all([a, b])
        await db.commit()
        items = [{"id": str(row.id), "version": 1} for row in [a, b]]
        payload = {"items": items, "action": "save"}
        path = URL + "/bulk"
        assert (await client.post(path, json=payload)).status_code == 403
        a.version += 1
        await db.commit()

        async def bulk():
            return await client.post(path, json=payload, headers=admin_auth)

        assert (await bulk()).status_code == 409
        assert (await client.get(URL + "?view=favorites")).json()["total"] == 0
        items[0]["version"] = 2
        assert (await bulk()).json() == {"changed": 2}
        a.version += 1
        await db.commit()
        items[0]["version"] = 3
        assert (await bulk()).json() == {"changed": 0}
        assert (await client.get(URL + "?view=changed")).json()["total"] == 1
        payload.update(action="tag", label="OWA")
        reader = SimpleNamespace(
            user=SimpleNamespace(id=app.state.test_admin["id"]),
            session=SimpleNamespace(csrf_hash=hash_token(admin_auth["X-CSRF-Token"])),
            permissions={"vulnerability:read"},
        )
        app.dependency_overrides[get_current_auth] = lambda: reader
        try:
            assert (await bulk()).status_code == 403
        finally:
            del app.dependency_overrides[get_current_auth]
        assert (await bulk()).json() == {"changed": 2}
        assert (await bulk()).json() == {"changed": 0}
        assert (await client.get(URL + "?tag=owa")).json()["total"] == 2
        payload.update(action="unsave")
        assert (await bulk()).json() == {"changed": 2}
        payload.update(items=items * 2)
        assert (await bulk()).status_code == 422
