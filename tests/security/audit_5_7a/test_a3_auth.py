"""5.7a area 3: authentication and authorization attacks through the real app (MOCK, file storage, temp home)."""

from __future__ import annotations

import re

import pytest
from httpx import ASGITransport, AsyncClient

from tests.unit.agentos.test_restructure_1_1b import _route_table, _v2_route_table
from agentos_server.permissions_table import PERMISSIONS

from .conftest import LEGACY, PASSWORD, UI


def make_app(project):
    from agentos_server.app import create_app

    return create_app(str(project))


def client(app, **headers) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", **headers})


def concrete(path: str) -> str:
    return re.sub(r"\{version\}", "1", re.sub(r"\{(?!version)[^}]+\}", "x", path))


async def login(c, username, password=PASSWORD):
    from tests.unit.agentos.sso.mfa_login import finish_login  # 6.4: admins pass the MFA step (D2)

    r = await c.post("/api/v2/auth/login", json={"username": username, "password": password}, headers=UI)
    r = await finish_login(c, r, username, UI)
    assert r.status_code == 200, r.text
    return r.json()["me"]


async def pat(app, username, role):
    svc = app.state.access
    if await svc.find_user(username) is None:
        await svc.create_user(username, None, role, PASSWORD)
    u = await svc.find_user(username)
    raw, _ = await svc.create_token(u["id"], f"{username}-pat", 30)
    return raw


def unsafe_routes(app):
    return sorted({(m, p) for p, m in _route_table(app) + _v2_route_table(app)
                   if m in ("POST", "PUT", "PATCH", "DELETE")})


@pytest.mark.asyncio
async def test_u1_csrf_on_every_state_changing_route(project):
    """Generated from the route table: an admin cookie session without the CSRF header, and with the header but a
    foreign Origin, is refused on EVERY unsafe route that is not public/slack_signed."""
    app = make_app(project)
    await app.state.access.create_user("root", None, "admin", PASSWORD)
    routes = unsafe_routes(app)
    assert len(routes) > 100
    leaks = []
    async with client(app) as c:
        me = await login(c, "root")
        for method, path in routes:
            cap = PERMISSIONS.get((method, path))
            if cap in ("public", "slack_signed"):
                continue
            r1 = await c.request(method, concrete(path), json={}, headers=UI)
            r2 = await c.request(method, concrete(path), json={},
                                 headers={"Origin": "http://evil.example", "X-AgentOS-CSRF": me["csrf_token"]})
            for label, r in (("no-header", r1), ("evil-origin", r2)):
                if cap == "scim_bearer":
                    # 6.4: an admin session grants nothing on SCIM (a SCIM bearer token is required): 401
                    refused = r.status_code == 401 and "SCIM bearer token" in r.text
                elif cap == "saml_signed":
                    # 6.4: the ACS ignores the session; without a signed response it redirects with an error
                    refused = r.status_code == 303 and r.headers.get("location", "").startswith("/?sso_error=")
                else:
                    refused = r.status_code == 403 and "CSRF" in r.text
                if not refused:
                    leaks.append((label, method, path, r.status_code))
    assert leaks == [], leaks


@pytest.mark.asyncio
async def test_u2_public_unsafe_routes_refuse_cross_site(project):
    app = make_app(project)
    async with client(app) as c:
        for method, path in unsafe_routes(app):
            if PERMISSIONS.get((method, path)) != "public":
                continue
            r = await c.request(method, concrete(path), json={"username": "x", "password": "y"},
                                headers={"Origin": "http://evil.example"})
            assert r.status_code == 403, (method, path, r.status_code)


@pytest.mark.asyncio
async def test_u3_session_fixation_attacker_cookie_is_not_adopted(project):
    app = make_app(project)
    await app.state.access.create_user("vic", None, "builder", PASSWORD)
    planted = "attacker-chosen-session-id-0123456789"
    async with client(app) as c:
        c.cookies.set("agentos_session", planted, domain="localhost")
        r = await c.post("/api/v2/auth/login", json={"username": "vic", "password": PASSWORD}, headers=UI)
        assert r.status_code == 200
        assert planted not in r.headers.get("set-cookie", "")
    async with client(app) as atk:
        atk.cookies.set("agentos_session", planted, domain="localhost")
        assert (await atk.get("/api/v2/auth/me")).status_code == 401


@pytest.mark.asyncio
async def test_u4_role_escalation_via_api(project):
    app = make_app(project)
    for role in ("viewer", "builder", "operator", "approver"):
        try:
            tok = await pat(app, f"esc-{role}", role)
        except Exception:
            continue  # role does not exist in this build
        me = await app.state.access.find_user(f"esc-{role}")
        async with client(app, Authorization=f"Bearer {tok}") as c:
            r = await c.put(f"/api/v2/users/{me['id']}", json={"role": "admin"})
            assert r.status_code == 403, (role, r.status_code)
            r = await c.post("/api/v2/users", json={"username": f"new-{role}", "role": "admin",
                                                     "password": "orchid-mountain-lamp-77"})
            assert r.status_code == 403, (role, r.status_code)
        assert (await app.state.access.find_user(f"esc-{role}"))["role"] == role


@pytest.mark.asyncio
async def test_u5_pat_scope_escape_via_password_reset(project):
    """Stolen admin PAT -> reset own password via the admin route -> full browser session (can mint PATs, change
    the password, survive the PAT's revocation)."""
    app = make_app(project)
    tok = await pat(app, "boss", "admin")
    me = await app.state.access.find_user("boss")
    async with client(app, Authorization=f"Bearer {tok}") as t:
        r = await t.post(f"/api/v2/users/{me['id']}/password", json={"new_password": "stolen-castle-river-88"})
        assert r.status_code == 403, "a token must not change its own user's password"
        # 5.7a F03 fix: the same escape through a new admin with a known password
        r = await t.post("/api/v2/users", json={"username": "shadow", "role": "admin", "password": PASSWORD})
        assert r.status_code == 403, "a token must not create a password login"
    assert await app.state.access.find_user("shadow") is None
    async with client(app, Authorization=f"Bearer {LEGACY}") as c:  # the local token (setup/automation) still can
        r = await c.post(f"/api/v2/users/{me['id']}/password", json={"new_password": "stolen-castle-river-88"})
        assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_u6_setup_after_first_admin_refused(project):
    app = make_app(project)
    async with client(app, Authorization=f"Bearer {LEGACY}") as c:
        body = {"username": "first", "display_name": "First", "password": PASSWORD}
        assert (await c.post("/api/v2/auth/setup", json=body)).status_code == 200
        body2 = {"username": "second", "display_name": "Second", "password": PASSWORD}
        assert (await c.post("/api/v2/auth/setup", json=body2)).status_code == 409
    async with client(app) as anon:  # without the local token, never
        assert (await anon.post("/api/v2/auth/setup", json=body2, headers=UI)).status_code in (401, 409)
    assert await app.state.access.find_user("second") is None


@pytest.mark.asyncio
async def test_u7_login_rate_limit_not_bypassed_by_spoofed_forwarded_for(project):
    app = make_app(project)
    await app.state.access.create_user("target", None, "viewer", PASSWORD)
    codes = []
    async with client(app) as c:
        for i in range(12):
            r = await c.post("/api/v2/auth/login", json={"username": "target", "password": f"wrong-{i}"},
                             headers={**UI, "X-Forwarded-For": f"198.51.100.{i}", "X-Real-IP": f"198.51.100.{i}"})
            codes.append(r.status_code)
    assert 429 in codes, codes


@pytest.mark.asyncio
async def test_u8_no_user_enumeration_in_login_errors(project):
    app = make_app(project)
    await app.state.access.create_user("real", None, "viewer", PASSWORD)
    async with client(app) as c:
        a = await c.post("/api/v2/auth/login", json={"username": "real", "password": "nope-nope-nope-1"}, headers=UI)
        b = await c.post("/api/v2/auth/login", json={"username": "ghost", "password": "nope-nope-nope-1"},
                         headers=UI)
    assert (a.status_code, a.json()) == (b.status_code, b.json())


@pytest.mark.asyncio
async def test_u9_disabled_legacy_token_is_dead(project):
    app = make_app(project)
    await app.state.access.create_user("root", None, "admin", PASSWORD)
    async with client(app, Authorization=f"Bearer {LEGACY}") as c:
        assert (await c.put("/api/v2/access/legacy-token", json={"enabled": False})).status_code == 200
    app.state.access._legacy_cache = None if hasattr(app.state.access, "_legacy_cache") else None
    async with client(app, Authorization=f"Bearer {LEGACY}") as c:
        r = await c.get("/api/v2/flows")
        assert r.status_code == 401
        r = await c.get("/api/v2/flows", headers={"Authorization": "", "X-AgentOS-Token": LEGACY})
        assert r.status_code == 401
