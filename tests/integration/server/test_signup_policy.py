"""Self sign-up with admin approval, and optional admin MFA (owner decision 2026-12-29), through the real app.

MOCK: file storage in a temp dir, throwaway passwords, no network. Covers: admin login without MFA by default, the
"require admin MFA" switch and AGENTOS_REQUIRE_ADMIN_MFA, sign-up off by default, a pending account having no access,
approve with a chosen role, reject, no self-chosen role or email, rate limit, pending cap, audit and permissions.
"""

from __future__ import annotations

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient

from agentos.security.access import passwords as pw

pytestmark = pytest.mark.asyncio

LEGACY = "signup-test-legacy-token"
PASSWORD = "violet-harbor-lantern-42"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}
ADMIN_H = {"Authorization": f"Bearer {LEGACY}"}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_V1_NO_AUTH", raising=False)
    monkeypatch.delenv("AGENTOS_REQUIRE_ADMIN_MFA", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def app(project):
    from agentos_server.app import create_app

    return create_app(str(project))


def client(app, **headers) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", **headers})


async def admin(app, name="boss"):
    svc = app.state.access
    if await svc.find_user(name) is None:
        await svc.create_user(name, None, "admin", PASSWORD)
    return await svc.find_user(name)


async def login(c, name, password=PASSWORD):
    return await c.post("/api/v2/auth/login", json={"username": name, "password": password}, headers=UI)


async def signup(c, name, password=PASSWORD, **extra):
    return await c.post("/api/v2/auth/signup", json={"username": name, "password": password, **extra}, headers=UI)


async def allow_signup(app, on=True):
    async with client(app, **ADMIN_H) as c:
        r = await c.put("/api/v2/access/policy", json={"allow_signup": on})
        assert r.status_code == 200, r.text
        return r.json()


async def actions(app):
    return [(e["action"], e["outcome"], e.get("details") or {}) for e in await app.state.audit.entries()]


# ------------------------------------------------------------------ admin MFA is optional by default


async def test_admin_logs_in_with_password_only_by_default(app):
    await admin(app)
    async with client(app) as c:
        r = await login(c, "boss")
        assert r.status_code == 200, r.text
        assert "mfa_required" not in r.json() and r.json()["me"]["role"] == "admin"
        assert (await c.get("/api/v2/auth/me")).status_code == 200
        mfa = (await c.get("/api/v2/auth/mfa")).json()
        assert mfa["required"] is False and mfa["enrolled"] is False


async def test_require_admin_mfa_switch_brings_back_enrolment(app):
    await admin(app)
    async with client(app, **ADMIN_H) as c:
        r = await c.put("/api/v2/access/policy", json={"require_admin_mfa": True})
        assert r.status_code == 200 and r.json()["require_admin_mfa"] is True
    async with client(app) as c:
        r = await login(c, "boss")
        assert r.status_code == 200 and r.json()["mfa_required"] and r.json()["enrol"] and "me" not in r.json()
    assert ("access_policy.update", "ok", {"require_admin_mfa": {"from": False, "to": True}}) in await actions(app)


async def test_env_forces_admin_mfa_and_it_cannot_be_turned_off(app, monkeypatch):
    monkeypatch.setenv("AGENTOS_REQUIRE_ADMIN_MFA", "1")
    await admin(app)
    async with client(app, **ADMIN_H) as c:
        pol = (await c.get("/api/v2/access/policy")).json()
        assert pol["require_admin_mfa"] is True and pol["require_admin_mfa_forced"] is True
        r = await c.put("/api/v2/access/policy", json={"require_admin_mfa": False})
        assert r.status_code == 409 and "AGENTOS_REQUIRE_ADMIN_MFA" in r.json()["detail"]
    async with client(app) as c:
        assert (await login(c, "boss")).json().get("mfa_required") is True


async def test_admin_can_still_turn_mfa_on_and_then_must_use_it(app):
    await admin(app)
    async with client(app) as c:
        assert (await login(c, "boss")).status_code == 200
        csrf = (await c.get("/api/v2/auth/me")).json()["csrf_token"]
        h = {**UI, "X-AgentOS-CSRF": csrf}
        s = await c.post("/api/v2/auth/mfa/setup", headers=h)
        assert s.status_code == 200, s.text
        code = pyotp.TOTP(s.json()["secret"]).now()
        assert (await c.post("/api/v2/auth/mfa/setup/confirm", json={"code": code}, headers=h)).status_code == 200
    async with client(app) as c:
        r = await login(c, "boss")
        assert r.json().get("mfa_required") is True and r.json()["enrol"] is False


async def test_break_glass_still_always_needs_mfa(app):
    u = await admin(app)
    await app.state.access.update_user(u["id"], break_glass=True)
    async with client(app) as c:
        assert (await login(c, "boss")).json().get("mfa_required") is True


async def test_policy_is_admin_only(app):
    await admin(app)
    await app.state.access.create_user("bob", None, "builder", PASSWORD)
    async with client(app) as c:
        assert (await login(c, "bob")).status_code == 200
        csrf = (await c.get("/api/v2/auth/me")).json()["csrf_token"]
        h = {**UI, "X-AgentOS-CSRF": csrf}
        assert (await c.get("/api/v2/access/policy")).status_code == 403
        assert (await c.put("/api/v2/access/policy", json={"allow_signup": True}, headers=h)).status_code == 403
    async with client(app, **ADMIN_H) as c:
        r = await c.put("/api/v2/access/policy", json={"allow_signup": "yes"})
        assert r.status_code == 422
        r = await c.put("/api/v2/access/policy", json={"allow_signup": True, "extra": 1})
        assert r.status_code == 422


# ------------------------------------------------------------------ sign-up


async def test_signup_is_off_by_default(app):
    await admin(app)
    async with client(app) as c:
        assert (await c.get("/api/v2/auth/status")).json()["signup"] is False
        r = await signup(c, "newbie")
        assert r.status_code == 403 and "turned off" in r.json()["detail"]
    assert await app.state.access.find_user("newbie") is None


async def test_signup_refused_before_first_admin_exists(app):
    async with client(app) as c:
        assert (await c.get("/api/v2/auth/status")).json()["signup"] is False
        r = await signup(c, "early")
        assert r.status_code == 409 and "first admin" in r.json()["detail"]


async def test_pending_account_has_no_access_until_approved(app):
    await admin(app)
    await allow_signup(app)
    async with client(app) as c:
        assert (await c.get("/api/v2/auth/status")).json()["signup"] is True
        r = await signup(c, "newbie", display_name="New Bie")
        assert r.status_code == 201 and r.json()["status"] == "pending", r.text
        assert "set-cookie" not in {k.lower() for k in r.headers}  # no session from a sign-up
        r = await login(c, "newbie")
        assert r.status_code == 403 and "waiting for an admin" in r.json()["detail"]
        r = await login(c, "newbie", "wrong-password-entirely-77")
        assert r.status_code == 401 and r.json()["detail"] == "Invalid username or password"
        assert (await c.get("/api/v2/flows")).status_code == 401
    svc = app.state.access
    u = await svc.find_user("newbie")
    assert u["pending"] and u["disabled"] and u["role"] == "viewer" and not u.get("email")
    assert await svc.memberships_of(u["id"]) == []
    assert ("user.signup", "ok", {"status": "pending"}) in await actions(app)


async def test_signup_cannot_choose_role_or_email(app):
    await admin(app)
    await allow_signup(app)
    async with client(app) as c:
        assert (await signup(c, "sneaky", role="admin")).status_code == 422
        assert (await signup(c, "sneaky", email="attacker@evil.example")).status_code == 422
        assert (await signup(c, "sneaky", pending=False)).status_code == 422
    assert await app.state.access.find_user("sneaky") is None


async def test_approve_with_role_gives_access(app):
    await admin(app)
    await allow_signup(app)
    async with client(app) as c:
        assert (await signup(c, "newbie")).status_code == 201
    uid = (await app.state.access.find_user("newbie"))["id"]
    async with client(app, **ADMIN_H) as c:
        users = (await c.get("/api/v2/users")).json()
        assert [x["pending"] for x in users if x["username"] == "newbie"] == [True]
        assert (await c.post(f"/api/v2/users/{uid}/approve", json={"role": "superuser"})).status_code == 400
        r = await c.post(f"/api/v2/users/{uid}/approve", json={"role": "builder"})
        assert r.status_code == 200 and r.json()["role"] == "builder" and not r.json()["pending"], r.text
        assert (await c.post(f"/api/v2/users/{uid}/approve", json={"role": "admin"})).status_code == 409
    async with client(app) as c:
        r = await login(c, "newbie")
        assert r.status_code == 200 and r.json()["me"]["role"] == "builder", r.text
        assert (await c.get("/api/v2/flows")).status_code == 200
    assert ("user.approve", "ok", {"role": "builder"}) in await actions(app)


async def test_reject_removes_the_request_and_frees_the_username(app):
    await admin(app)
    await allow_signup(app)
    async with client(app) as c:
        assert (await signup(c, "newbie")).status_code == 201
    uid = (await app.state.access.find_user("newbie"))["id"]
    async with client(app, **ADMIN_H) as c:
        r = await c.post(f"/api/v2/users/{uid}/reject")
        assert r.status_code == 200 and r.json()["rejected"] is True
        assert (await c.post(f"/api/v2/users/{uid}/reject")).status_code == 404
    assert await app.state.access.find_user("newbie") is None
    async with client(app) as c:
        assert (await login(c, "newbie")).status_code == 401
        assert (await signup(c, "newbie")).status_code == 201  # the name is free again
    assert ("user.reject", "ok", {"username": "newbie"}) in await actions(app)


async def test_cannot_reject_or_approve_a_normal_user(app):
    boss = await admin(app)
    async with client(app, **ADMIN_H) as c:
        assert (await c.post(f"/api/v2/users/{boss['id']}/reject")).status_code == 409
        assert (await c.post(f"/api/v2/users/{boss['id']}/approve", json={"role": "viewer"})).status_code == 409
    assert await app.state.access.find_user("boss") is not None


async def test_pending_account_cannot_be_enabled_by_the_edit_route(app):
    await admin(app)
    await allow_signup(app)
    async with client(app) as c:
        assert (await signup(c, "newbie")).status_code == 201
    uid = (await app.state.access.find_user("newbie"))["id"]
    async with client(app, **ADMIN_H) as c:
        r = await c.put(f"/api/v2/users/{uid}", json={"disabled": False})
        assert r.status_code == 409 and "approve or reject" in r.json()["detail"]


async def test_approve_and_reject_are_admin_only(app):
    await admin(app)
    await allow_signup(app)
    await app.state.access.create_user("bob", None, "builder", PASSWORD)
    async with client(app) as c:
        assert (await signup(c, "newbie")).status_code == 201
    uid = (await app.state.access.find_user("newbie"))["id"]
    async with client(app) as c:
        assert (await login(c, "bob")).status_code == 200
        h = {**UI, "X-AgentOS-CSRF": (await c.get("/api/v2/auth/me")).json()["csrf_token"]}
        assert (await c.post(f"/api/v2/users/{uid}/approve", json={"role": "admin"}, headers=h)).status_code == 403
        assert (await c.post(f"/api/v2/users/{uid}/reject", headers=h)).status_code == 403
    assert (await app.state.access.find_user("newbie"))["pending"] is True


async def test_signup_validates_and_refuses_duplicates(app):
    await admin(app)
    await allow_signup(app)
    async with client(app) as c:
        assert (await signup(c, "x")).status_code == 400              # username too short
        assert (await signup(c, "shorty", "short")).status_code == 400  # password rules
        assert (await signup(c, "boss")).status_code == 409           # taken by the admin
        assert (await signup(c, "BOSS")).status_code == 409           # usernames are case-insensitive


async def test_signup_rate_limited_per_ip(app):
    await admin(app)
    await allow_signup(app)
    async with client(app) as c:
        codes = [(await signup(c, f"user{i}")).status_code for i in range(6)]
    assert codes[:5] == [201] * 5 and codes[5] == 429


async def test_pending_requests_are_capped(app, monkeypatch):
    from agentos_server.routes_v2 import access as routes

    monkeypatch.setattr(routes, "MAX_PENDING_SIGNUPS", 2)
    app.state.signup_limiter._per_hour = 100
    await admin(app)
    await allow_signup(app)
    async with client(app) as c:
        codes = [(await signup(c, f"user{i}")).status_code for i in range(3)]
    assert codes == [201, 201, 429]


async def test_turning_signup_off_keeps_pending_requests_for_the_admin(app):
    await admin(app)
    await allow_signup(app)
    async with client(app) as c:
        assert (await signup(c, "newbie")).status_code == 201
    await allow_signup(app, on=False)
    async with client(app) as c:
        assert (await signup(c, "another")).status_code == 403
    assert (await app.state.access.find_user("newbie"))["pending"] is True
