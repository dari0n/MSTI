from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.api.deps import get_current_auth
from app.models.intelligence import Vulnerability

URL = "/api/v1/vulnerabilities"


@pytest.fixture
async def entry(app):
    async with app.state.sessionmaker() as db:
        v = Vulnerability(
            record_type="ADVISORY", title="Update", normalization_key="GHSA-test-abcd-1234"
        )
        db.add(v)
        await db.commit()
        return v.id


async def test_personal_favorites(app, client, admin_auth, entry):
    url = f"{URL}/{entry}/favorite"
    assert (await client.put(url + "?version=1")).status_code == 403
    for _ in range(2):
        response = await client.put(url + "?version=1", headers=admin_auth)
        assert response.status_code == 200, response.text
    result = (await client.get(URL + "?view=favorites&q=GHSA-test")).json()
    assert result["total"] == 1 and result["items"][0]["favorite"]
    assert not result["items"][0]["changed"]
    assert (await client.get(URL + "?view=favorites&q=missing")).json()["total"] == 0
    other = SimpleNamespace(user=SimpleNamespace(id=uuid4()), permissions={"vulnerability:read"})
    app.dependency_overrides[get_current_auth] = lambda: other
    try:
        assert (await client.get(URL + "?view=favorites")).json()["total"] == 0
        assert not (await client.get(URL)).json()["items"][0]["favorite"]
    finally:
        del app.dependency_overrides[get_current_auth]
    async with app.state.sessionmaker() as db:
        v = await db.get(Vulnerability, entry)
        v.version += 1
        await db.commit()
    changed = (await client.get(URL + "?view=changed")).json()
    assert changed["total"] == 1 and changed["items"][0]["changed"]
    assert (await client.put(url + "?version=1", headers=admin_auth)).status_code == 409
    assert (await client.put(url + "?version=2", headers=admin_auth)).status_code == 200
    assert (await client.get(URL + "?view=changed")).json()["total"] == 0
    assert (await client.delete(url)).status_code == 403
    for _ in range(2):
        assert (await client.delete(url, headers=admin_auth)).status_code == 200
    assert (await client.get(URL + "?view=favorites")).json()["total"] == 0
    assert (await client.get(URL)).json()["total"] == 1


async def test_invalid_favorites(client, admin_auth):
    url = f"{URL}/{uuid4()}/favorite"
    assert (await client.put(url + "?version=1", headers=admin_auth)).status_code == 404
    assert (await client.put(url + "?version=0", headers=admin_auth)).status_code == 422
    assert (await client.get(URL + "?view=unknown")).status_code == 422


async def test_favorites_anonymous(client, entry):
    assert (await client.put(f"{URL}/{entry}/favorite?version=1")).status_code == 401
