"""5.7b first-run onboarding checklist API (MOCK, file storage, temp home via conftest).

Per-user progress: each user sees and changes only their own record; the user id comes from the principal, never
from the request. The legacy token has no user (read-only view, PUT refused). Unknown steps are refused. Auto-ticks
come from what exists (a run, a pack, a channel, a vault *_API_KEY name). Nothing here touches a security setting.
"""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient
from tests.unit.agentos.sso.mfa_login import finish_login  # 6.4: admins pass the MFA step (D2)

from agentos.security.access import passwords as pw

LEGACY = "onboarding-test-legacy-token"
PASSWORD = "amber-quarry-willow-58"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_V1_NO_AUTH", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    from agentos_server.app import create_app

    return create_app(str(tmp_path))


def _client(app, **headers) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", **headers})


async def _session(app, username: str, role: str) -> AsyncClient:
    svc = app.state.access
    if await svc.find_user(username) is None:
        await svc.create_user(username, None, role, PASSWORD)
    c = _client(app)
    r = await c.post("/api/v2/auth/login", json={"username": username, "password": PASSWORD}, headers=UI)
    r = await finish_login(c, r, username, UI)
    assert r.status_code == 200, r.text
    c.headers.update({**UI, "X-AgentOS-CSRF": r.json()["me"]["csrf_token"]})
    return c


@pytest.mark.asyncio
async def test_new_user_sees_four_open_steps(app):
    async with app.router.lifespan_context(app):
        c = await _session(app, "alice", "admin")
        r = await c.get("/api/v2/me/onboarding")
        assert r.status_code == 200, r.text
        body = r.json()
        assert [s["id"] for s in body["steps"]] == ["connect_model", "demo_flow", "install_pack", "setup_approvals"]
        assert body["completed"] == 0 and body["total"] == 4
        assert body["dismissed"] is False and body["persisted"] is True
        assert all(s["path"].startswith("/") for s in body["steps"])
        await c.aclose()


@pytest.mark.asyncio
async def test_progress_is_saved_per_user(app):
    async with app.router.lifespan_context(app):
        alice = await _session(app, "alice", "admin")
        bob = await _session(app, "bob", "viewer")
        r = await alice.put("/api/v2/me/onboarding", json={"done": ["demo_flow", "install_pack"]})
        assert r.status_code == 200, r.text
        assert r.json()["completed"] == 2
        # survives a new request and is not visible to another user
        ticked = {s["id"] for s in (await alice.get("/api/v2/me/onboarding")).json()["steps"] if s["ticked"]}
        assert ticked == {"demo_flow", "install_pack"}
        assert (await bob.get("/api/v2/me/onboarding")).json()["completed"] == 0
        # dismiss is separate from done
        r = await bob.put("/api/v2/me/onboarding", json={"dismissed": True})
        assert r.json()["dismissed"] is True and r.json()["completed"] == 0
        assert (await alice.get("/api/v2/me/onboarding")).json()["dismissed"] is False
        await alice.aclose()
        await bob.aclose()


@pytest.mark.asyncio
async def test_unknown_step_refused_and_body_cannot_pick_user(app):
    async with app.router.lifespan_context(app):
        alice = await _session(app, "alice", "builder")
        r = await alice.put("/api/v2/me/onboarding", json={"done": ["make_me_admin"]})
        assert r.status_code == 400 and "unknown onboarding step" in r.text
        # extra fields (e.g. a user id) are ignored: the record is the caller's own
        r = await alice.put("/api/v2/me/onboarding", json={"done": ["demo_flow"], "user_id": "someone-else"})
        assert r.status_code == 200
        st = await app.state.onboarding.get((await app.state.access.find_user("alice"))["id"])
        assert st.done == ["demo_flow"]
        await alice.aclose()


@pytest.mark.asyncio
async def test_put_needs_csrf_and_login(app):
    async with app.router.lifespan_context(app):
        anon = _client(app, **UI)
        assert (await anon.get("/api/v2/me/onboarding")).status_code == 401
        alice = await _session(app, "alice", "viewer")
        no_csrf = _client(app, **UI)
        no_csrf.cookies = alice.cookies
        assert (await no_csrf.put("/api/v2/me/onboarding", json={"dismissed": True})).status_code == 403
        await anon.aclose()
        await alice.aclose()
        await no_csrf.aclose()


@pytest.mark.asyncio
async def test_legacy_token_reads_but_cannot_save(app):
    async with app.router.lifespan_context(app):
        c = _client(app, Authorization=f"Bearer {LEGACY}")
        r = await c.get("/api/v2/me/onboarding")
        assert r.status_code == 200 and r.json()["persisted"] is False
        r = await c.put("/api/v2/me/onboarding", json={"dismissed": True})
        assert r.status_code == 400 and "user account" in r.text
        await c.aclose()


@pytest.mark.asyncio
async def test_auto_tick_from_vault_key_name(app):
    async with app.router.lifespan_context(app):
        await app.state.vault.put("GROQ_API_KEY", "onboarding-test-value-not-a-key")
        c = await _session(app, "alice", "admin")
        text = (await c.get("/api/v2/me/onboarding")).text
        steps = {s["id"]: s for s in (await c.get("/api/v2/me/onboarding")).json()["steps"]}
        assert steps["connect_model"]["auto"] is True and steps["connect_model"]["done"] is True
        assert steps["connect_model"]["ticked"] is False
        assert "onboarding-test-value" not in text  # names only, never values
        await c.aclose()
