"""UI themes: /api/v2/me/preferences (MOCK, file storage, temp home via conftest; the LIVE Mongo half is
tests/unit/agentos/test_preferences_mongo_live.py).

Defaults, save, per-user isolation, strict validation (unknown theme / effects / field), body cap, legacy token, CSRF,
one choice per user across workspaces, and "appearance only" (no permission changes).
"""

from __future__ import annotations

import json

import pytest

from agentos.builder.preferences import THEME_IDS, PreferencesStore, preferences_store_for
from agentos.integrations.notify.store import FileDocs
from tests.integration.server.test_onboarding_5_7b import (  # noqa: F401  (fixtures and login helpers)
    LEGACY,
    UI,
    _client,
    _session,
    app,
    cheap_scrypt,
)

URL = "/api/v2/me/preferences"


@pytest.mark.asyncio
async def test_defaults_save_and_partial_update(app):  # noqa: F811
    async with app.router.lifespan_context(app):
        alice = await _session(app, "alice", "viewer")
        v = (await alice.get(URL)).json()
        assert (v["theme"], v["effects"], v["persisted"]) == ("classic", "full", True)
        assert [t["id"] for t in v["themes"]] == ["classic", "redops"]
        r = await alice.put(URL, json={"theme": "redops", "effects": "subtle"})
        assert r.status_code == 200 and (r.json()["theme"], r.json()["effects"]) == ("redops", "subtle")
        assert (await alice.put(URL, json={"effects": "off"})).json()["theme"] == "redops"  # the other field is kept
        v = (await alice.get(URL)).json()
        assert (v["theme"], v["effects"]) == ("redops", "off")
        await alice.aclose()


@pytest.mark.asyncio
async def test_users_are_isolated_and_the_body_cannot_name_a_user(app):  # noqa: F811
    async with app.router.lifespan_context(app):
        alice, bob = await _session(app, "alice", "viewer"), await _session(app, "bob", "builder")
        bob_id = (await app.state.access.find_user("bob"))["id"]
        await alice.put(URL, json={"theme": "redops"})
        assert (await bob.get(URL)).json()["theme"] == "classic"
        for key in ("user_id", "id", "user"):
            r = await alice.put(URL, json={"theme": "redops", key: bob_id})
            assert r.status_code == 422, r.text
        r = await alice.put(f"{URL}?user_id={bob_id}", json={"theme": "redops"})  # a query parameter is ignored
        assert r.status_code == 200
        assert (await alice.get(f"{URL}?user_id={bob_id}")).json()["theme"] == "redops"
        assert (await bob.get(URL)).json()["theme"] == "classic"
        await alice.aclose()
        await bob.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    {"theme": "matrix"}, {"theme": ""}, {"theme": "RedOps"}, {"theme": "redops\"] *{}"}, {"theme": 1}, {"theme": ["redops"]},
    {"effects": "max"}, {"effects": True}, {"theme": "redops", "role": "admin"}, ["redops"], "redops", None,
])
async def test_invalid_input_is_refused_and_not_echoed(app, body):  # noqa: F811
    async with app.router.lifespan_context(app):
        alice = await _session(app, "alice", "viewer")
        r = await alice.put(URL, json=body)
        assert r.status_code == 422, r.text
        assert "matrix" not in r.text
        assert (await alice.get(URL)).json()["theme"] == "classic"
        assert (await alice.put(URL, content=b"{not json", headers={"Content-Type": "application/json"})).status_code == 422
        await alice.aclose()


@pytest.mark.asyncio
async def test_oversized_body_is_refused_declared_or_streamed(app):  # noqa: F811
    async with app.router.lifespan_context(app):
        alice = await _session(app, "alice", "viewer")
        big = json.dumps({"theme": "redops", "x": "a" * 5000}).encode()
        assert (await alice.put(URL, content=big)).status_code == 413

        async def chunks():  # no Content-Length: the cap must hold on the stream itself
            for i in range(0, len(big), 500):
                yield big[i:i + 500]

        assert (await alice.put(URL, content=chunks())).status_code == 413
        assert (await alice.get(URL)).json()["theme"] == "classic"
        await alice.aclose()


@pytest.mark.asyncio
async def test_login_csrf_and_legacy_token(app):  # noqa: F811
    async with app.router.lifespan_context(app):
        anon = _client(app, **UI)
        assert (await anon.get(URL)).status_code == 401
        assert (await anon.put(URL, json={"theme": "redops"})).status_code == 401
        alice = await _session(app, "alice", "viewer")
        no_csrf = _client(app, **UI)
        no_csrf.cookies = alice.cookies
        assert (await no_csrf.put(URL, json={"theme": "redops"})).status_code == 403
        legacy = _client(app, Authorization=f"Bearer {LEGACY}")
        v = (await legacy.get(URL)).json()
        assert (v["theme"], v["effects"], v["persisted"]) == ("classic", "full", False)
        r = await legacy.put(URL, json={"theme": "redops"})
        assert r.status_code == 400 and "user account" in r.text
        for c in (anon, alice, no_csrf, legacy):
            await c.aclose()


@pytest.mark.asyncio
async def test_the_choice_follows_the_user_across_workspaces_and_grants_nothing(app):  # noqa: F811
    async with app.router.lifespan_context(app):
        alice = await _session(app, "alice", "viewer")
        uid = (await app.state.access.find_user("alice"))["id"]
        reg = app.state.workspaces.registry
        await reg.create("acme", "Acme")
        await app.state.access.set_member("acme", uid, "viewer", by="test")
        before = (await alice.get("/api/v2/auth/me")).json()["capabilities"]
        await alice.put(URL, json={"theme": "redops"})
        assert (await alice.post("/api/v2/auth/workspace", json={"workspace_id": "acme"})).status_code == 200
        me = (await alice.get("/api/v2/auth/me")).json()
        assert me["workspace_id"] == "acme" and me["capabilities"] == before
        assert (await alice.get(URL)).json()["theme"] == "redops"
        await alice.aclose()


@pytest.mark.asyncio
async def test_file_store_persists_and_drops_a_removed_theme(tmp_path):
    path = tmp_path / "user_preferences.json"
    await PreferencesStore(FileDocs(path)).update("u1", theme="redops", effects="subtle")
    p = await PreferencesStore(FileDocs(path)).get("u1")  # a new store: read back from disk
    assert (p.theme, p.effects) == ("redops", "subtle")
    await FileDocs(path).put({"id": "u1", "theme": "removed-theme", "effects": "loud"})
    p = await PreferencesStore(FileDocs(path)).get("u1")
    assert (p.theme, p.effects) == ("classic", "full")
    with pytest.raises(ValueError):
        await PreferencesStore(FileDocs(path)).update("u1", theme="removed-theme")
    assert THEME_IDS == {"classic", "redops"}


@pytest.mark.asyncio
async def test_file_store_location_is_the_instance_folder(tmp_path):
    from agentos.storage.ports import SystemHandle

    store = preferences_store_for(SystemHandle(backend="file", location=str(tmp_path)))
    await store.update("u1", theme="redops")
    assert (tmp_path / ".agentos" / "state" / "user_preferences.json").is_file()


def test_backed_up_and_instance_wide_on_mongo():
    from agentos.storage.backup import archive
    from agentos.storage.mongo.workspace import GLOBAL_COLLECTIONS

    assert "user_preferences" in GLOBAL_COLLECTIONS
    assert "user_preferences" in archive.MONGO_COLLECTIONS
