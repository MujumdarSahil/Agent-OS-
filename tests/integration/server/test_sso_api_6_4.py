"""6.4 Part A through the real app (MOCK: file storage in a temp dir, in-process fake OIDC IdP, throwaway keys).

OIDC login end to end (JIT, role mapping, email linking, fixed redirect, login CSRF, forged tokens), password login
policy with SSO on (break-glass only, audited, can be disabled), mandatory admin MFA (enrol at next login), MFA verify /
replay / pending-token isolation, self-service MFA, admin MFA reset, session fixation and logout.
Threats: docs/evidence/6.4.md T-30 .. T-49.
"""

from __future__ import annotations

import hashlib
import re

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient

from agentos.security.access import passwords as pw

pytest.importorskip("joserfc")

from tests.unit.agentos.sso.fake_idp import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeOIDCProvider  # noqa: E402

LEGACY = "sso-test-legacy-token"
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
    # 6.4 D2 (mandatory admin MFA) is opt-in since 2026-12-29 (owner decision); these tests cover that mode.
    monkeypatch.setenv("AGENTOS_REQUIRE_ADMIN_MFA", "1")
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def app(project):
    from agentos_server.app import create_app

    a = create_app(str(project))
    a.state.idp = FakeOIDCProvider()
    a.state.sso.http = a.state.idp
    return a


def client(app, **headers) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", **headers})


async def configure_oidc(app, **extra):
    cfg = {"oidc": {"enabled": True, "issuer": ISSUER, "client_id": CLIENT_ID},
           "role_rules": [{"group": "agentos-builders", "role": "builder"},
                          {"group": "agentos-admins", "role": "admin"}],
           "jit_create": True, **extra}
    async with client(app, **ADMIN_H) as c:
        r = await c.put("/api/v2/sso/oidc/client-secret", json={"client_secret": CLIENT_SECRET})
        assert r.status_code == 200, r.text
        r = await c.put("/api/v2/sso/config", json=cfg)
        assert r.status_code == 200, r.text
        return r.json()


async def sso_login(c, app, params_extra=None, **claims):
    r = await c.get("/api/v2/auth/sso/oidc/start")
    assert r.status_code == 302, r.text
    code, state, _ = app.state.idp.authorize(r.headers["location"], **claims)
    return await c.get("/api/v2/auth/sso/oidc/callback", params={"code": code, "state": state, **(params_extra or {})})


def sso_error(r) -> str | None:
    if r.status_code != 303:
        return None
    m = re.search(r"sso_error=([a-z_]+)", r.headers["location"])
    return m.group(1) if m else None


async def audit_actions(app) -> list[tuple[str, str, dict]]:
    return [(e["action"], e["outcome"], e.get("details") or {}) for e in await app.state.audit.entries()]


async def make_user(app, name, role, **fields):
    svc = app.state.access
    u = await svc.create_user(name, None, role, PASSWORD)
    if fields:
        await svc.update_user(u["id"], **fields)
    return await svc.find_user(name)


async def password_login(c, name, password=PASSWORD):
    return await c.post("/api/v2/auth/login", json={"username": name, "password": password}, headers=UI)


def totp_now(secret: str, app, offset_steps: int = 0) -> str:
    return pyotp.TOTP(secret).at(app.state.mfa._clock() + offset_steps * 30)


async def enrol_via_login(c, app, name) -> tuple[str, list[str], dict]:
    """Admin with no MFA: password -> enrolment-only pending token -> secret -> confirm -> session."""
    r = await password_login(c, name)
    assert r.status_code == 200 and r.json()["mfa_required"] and r.json()["enrol"], r.text
    tok = r.json()["mfa_token"]
    r = await c.post("/api/v2/auth/mfa/enrol/start", json={"mfa_token": tok}, headers=UI)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = await c.post("/api/v2/auth/mfa/enrol/confirm", json={"mfa_token": tok, "code": totp_now(secret, app)},
                     headers=UI)
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"], r.json()["me"]


# ------------------------------------------------------------------ OIDC end to end


@pytest.mark.asyncio
async def test_oidc_login_jit_role_and_session(app):
    await configure_oidc(app)
    async with client(app) as c:
        r = await sso_login(c, app)
        assert r.status_code == 200 and "url=/" in r.text, r.text
        assert "agentos_session" in r.headers.get("set-cookie", "")
        me = (await c.get("/api/v2/auth/me")).json()
    assert me["username"] == "alice" and me["role"] == "builder" and me["kind"] == "session"
    user = await app.state.access.find_user("alice")
    assert user["sso"]["provider"] == "oidc" and not user["password_hash"].startswith("scrypt$")
    acts = await audit_actions(app)
    assert ("user.create", "ok", {"role": "builder", "via": "sso_oidc"}) in acts
    assert any(a == "auth.sso_login" and o == "ok" and d.get("provider") == "oidc" for a, o, d in acts)


@pytest.mark.asyncio
async def test_oidc_no_mapping_refused(app):
    await configure_oidc(app)
    async with client(app) as c:
        r = await sso_login(c, app, groups=["marketing"])
        assert sso_error(r) == "no_role_mapping"
        assert (await c.get("/api/v2/auth/me")).status_code == 401
    assert await app.state.access.find_user("alice") is None


@pytest.mark.asyncio
async def test_oidc_default_role_used_when_set(app):
    await configure_oidc(app, default_role="viewer")
    async with client(app) as c:
        await sso_login(c, app, groups=["marketing"])
        assert (await c.get("/api/v2/auth/me")).json()["role"] == "viewer"


@pytest.mark.asyncio
async def test_oidc_jit_off_no_account(app):
    await configure_oidc(app, jit_create=False)
    async with client(app) as c:
        assert sso_error(await sso_login(c, app)) == "no_account"


@pytest.mark.asyncio
async def test_oidc_email_unverified_refused(app):
    await configure_oidc(app, jit_create=False, link_by_email=True)
    await make_user(app, "alice-local", "viewer", email="alice@corp.example")
    async with client(app) as c:
        assert sso_error(await sso_login(c, app, email_verified=False)) == "email_not_verified"
        assert (await c.get("/api/v2/auth/me")).status_code == 401


@pytest.mark.asyncio
async def test_oidc_link_by_verified_email_then_by_subject(app):
    await configure_oidc(app, jit_create=False, link_by_email=True)
    local = await make_user(app, "alice-local", "viewer", email="alice@corp.example")
    async with client(app) as c:
        await sso_login(c, app)
        me = (await c.get("/api/v2/auth/me")).json()
    assert me["user_id"] == local["id"] and me["role"] == "builder"  # role now from the IdP group
    async with client(app) as c:  # later the IdP email changes: the (iss, sub) link still finds the same user
        await sso_login(c, app, email="alice.new@corp.example")
        assert (await c.get("/api/v2/auth/me")).json()["user_id"] == local["id"]


@pytest.mark.asyncio
async def test_oidc_break_glass_account_never_linked_or_used(app):
    await configure_oidc(app, jit_create=False, link_by_email=True)
    await make_user(app, "bg-admin", "admin", email="alice@corp.example", break_glass=True)
    async with client(app) as c:
        assert sso_error(await sso_login(c, app)) == "no_account"


@pytest.mark.asyncio
async def test_oidc_role_recomputed_each_login(app):
    await configure_oidc(app)
    await make_user(app, "keeper", "admin")  # so demoting alice never hits the last-admin rule
    async with client(app) as c:
        await sso_login(c, app, groups=["agentos-admins"])
        assert (await c.get("/api/v2/auth/me")).json()["role"] == "admin"
    async with client(app) as c:
        await sso_login(c, app, groups=["agentos-builders"])
        assert (await c.get("/api/v2/auth/me")).json()["role"] == "builder"
    acts = await audit_actions(app)
    assert ("user.role_change", "ok", {"from": "admin", "to": "builder", "via": "sso_oidc"}) in acts


@pytest.mark.asyncio
async def test_oidc_callback_redirect_fixed(app):
    await configure_oidc(app)
    async with client(app) as c:
        r = await sso_login(c, app, params_extra={"return_to": "https://evil.example/", "next": "//evil.example"})
    assert r.status_code == 200 and "evil" not in r.text and "url=/'" in r.text


@pytest.mark.asyncio
async def test_oidc_login_csrf_other_browser(app):
    await configure_oidc(app)
    async with client(app) as attacker, client(app) as victim:
        r = await attacker.get("/api/v2/auth/sso/oidc/start")
        code, state, _ = app.state.idp.authorize(r.headers["location"], sub="attacker-sub")
        await victim.get("/api/v2/auth/sso/oidc/start")  # the victim has its own binding cookie
        r = await victim.get("/api/v2/auth/sso/oidc/callback", params={"code": code, "state": state})
        assert sso_error(r) == "sso_failed"
        assert (await victim.get("/api/v2/auth/me")).status_code == 401
    acts = await audit_actions(app)
    assert any(a == "auth.sso_login" and o == "failed" and d.get("reason") == "state_wrong_browser"
               for a, o, d in acts)


@pytest.mark.asyncio
async def test_oidc_forged_token_refused_and_audited(app):
    from joserfc.jwk import RSAKey

    await configure_oidc(app)
    app.state.idp.sign_with = RSAKey.generate_key(2048, parameters={"kid": "k1"}, private=True)
    async with client(app) as c:
        assert sso_error(await sso_login(c, app)) == "sso_failed"
        assert (await c.get("/api/v2/auth/me")).status_code == 401
    acts = await audit_actions(app)
    assert any(a == "auth.sso_login" and o == "failed" and d.get("reason") == "bad_signature" for a, o, d in acts)


@pytest.mark.asyncio
async def test_oidc_disabled_user_refused(app):
    await configure_oidc(app)
    await make_user(app, "keeper", "admin")
    async with client(app) as c:
        await sso_login(c, app)
    u = await app.state.access.find_user("alice")
    await app.state.access.update_user(u["id"], disabled=True)
    async with client(app) as c:
        assert sso_error(await sso_login(c, app)) == "user_disabled"


@pytest.mark.asyncio
async def test_oidc_start_when_disabled(app):
    async with client(app) as c:
        r = await c.get("/api/v2/auth/sso/oidc/start")
        assert sso_error(r) == "oidc_disabled"


@pytest.mark.asyncio
async def test_oidc_extra_missing_answers_501(app, monkeypatch):
    from agentos.security.access.sso import oidc
    from agentos.security.access.sso.oidc import SSOUnavailable

    await configure_oidc(app)

    def missing():
        raise SSOUnavailable("OIDC needs the optional dependencies: pip install 'agentos-secure[sso]'")

    monkeypatch.setattr(oidc, "require_jose", missing)
    app.state.sso._oidc = None
    async with client(app) as c:
        r = await c.get("/api/v2/auth/sso/oidc/start")
    assert r.status_code == 501 and "agentos-secure[sso]" in r.json()["detail"]


# ------------------------------------------------------------------ SSO admin config


@pytest.mark.asyncio
async def test_sso_config_validation_and_no_secret_leak(app):
    async with client(app, **ADMIN_H) as c:
        for bad in ({"oidc": {"allowed_algs": ["HS256"]}}, {"oidc": {"allowed_algs": ["none"]}},
                    {"oidc": {"issuer": "http://idp.example.test"}}, {"oidc": {"enabled": True}},
                    {"role_rules": [{"group": "x", "role": "root"}]}, {"surprise": 1}):
            r = await c.put("/api/v2/sso/config", json=bad)
            assert r.status_code == 400, (bad, r.text)
    await configure_oidc(app)
    async with client(app, **ADMIN_H) as c:
        r = await c.get("/api/v2/sso/config")
    assert r.json()["oidc"]["has_client_secret"] is True and CLIENT_SECRET not in r.text
    assert r.json()["redirect_uri"].endswith("/api/v2/auth/sso/oidc/callback")


@pytest.mark.asyncio
async def test_sso_config_admin_only_and_pat_cannot_set_secret(app):
    svc = app.state.access
    b = await svc.create_user("bob", None, "builder", PASSWORD)
    a = await svc.create_user("ada", None, "admin", PASSWORD)
    braw, _ = await svc.create_token(b["id"], "b", 30)
    araw, _ = await svc.create_token(a["id"], "a", 30)
    async with client(app, Authorization=f"Bearer {braw}") as c:
        assert (await c.get("/api/v2/sso/config")).status_code == 403
        assert (await c.put("/api/v2/sso/config", json={"jit_create": True})).status_code == 403
    async with client(app, Authorization=f"Bearer {araw}") as c:
        r = await c.put("/api/v2/sso/oidc/client-secret", json={"client_secret": "x"})
        assert r.status_code == 403


@pytest.mark.asyncio
async def test_auth_status_reports_sso(app):
    await configure_oidc(app)
    async with client(app) as c:
        s = (await c.get("/api/v2/auth/status")).json()
    assert s["sso"]["oidc"] is True and s["sso"]["saml"] is False and s["sso"]["password_login"] == "break_glass"


# ------------------------------------------------------------------ password policy and break-glass (D3, T-48)


@pytest.mark.asyncio
async def test_password_login_refused_when_sso_on(app):
    await make_user(app, "vera", "viewer")
    await configure_oidc(app)
    async with client(app) as c:
        r = await password_login(c, "vera")
        assert r.status_code == 401 and r.json()["detail"] == "Invalid username or password"
    acts = await audit_actions(app)
    assert any(a == "auth.login" and o == "failed" and d.get("reason") == "sso_required" for a, o, d in acts)


@pytest.mark.asyncio
async def test_break_glass_login_requires_mfa_and_is_audited(app):
    adm = await make_user(app, "bg-admin", "admin")
    async with client(app) as c:  # enrol MFA while SSO is still off (admins must anyway)
        secret, _, _ = await enrol_via_login(c, app, "bg-admin")
    async with client(app, **ADMIN_H) as c:
        r = await c.put(f"/api/v2/users/{adm['id']}", json={"break_glass": True})
        assert r.status_code == 200 and r.json()["break_glass"] is True
    await configure_oidc(app)
    async with client(app) as c:
        r = await password_login(c, "bg-admin")
        assert r.status_code == 200 and r.json()["mfa_required"] and not r.json()["enrol"]
        r = await c.post("/api/v2/auth/mfa/verify",
                         json={"mfa_token": r.json()["mfa_token"], "code": totp_now(secret, app, 1)}, headers=UI)
        assert r.status_code == 200 and r.json()["me"]["username"] == "bg-admin", r.text
    acts = await audit_actions(app)
    assert ("user.break_glass", "ok", {"from": False, "to": True}) in acts
    assert any(a == "auth.break_glass_login" and o == "ok" for a, o, d in acts)


@pytest.mark.asyncio
async def test_break_glass_can_be_disabled(app):
    adm = await make_user(app, "bg-admin", "admin")
    await app.state.access.update_user(adm["id"], break_glass=True)
    await configure_oidc(app, break_glass_enabled=False)
    async with client(app) as c:
        assert (await password_login(c, "bg-admin")).status_code == 401
    acts = await audit_actions(app)
    assert any(a == "sso.break_glass_disable" for a, _, _ in acts)


@pytest.mark.asyncio
async def test_break_glass_flag_admin_only(app):
    v = await make_user(app, "vic", "viewer")
    raw, _ = await app.state.access.create_token(v["id"], "v", 30)
    async with client(app, Authorization=f"Bearer {raw}") as c:
        assert (await c.put(f"/api/v2/users/{v['id']}", json={"break_glass": True})).status_code == 403


# ------------------------------------------------------------------ MFA (D2, T-44 .. T-49)


@pytest.mark.asyncio
async def test_admin_must_enrol_mfa(app):
    await make_user(app, "ada", "admin")
    async with client(app) as c:
        r = await password_login(c, "ada")
        body = r.json()
        assert r.status_code == 200 and body["mfa_required"] and body["enrol"] and "me" not in body
        assert "agentos_session" not in r.headers.get("set-cookie", "")
        assert (await c.get("/api/v2/auth/me")).status_code == 401
        r = await c.post("/api/v2/auth/mfa/verify", json={"mfa_token": body["mfa_token"], "code": "123456"},
                         headers=UI)
        assert r.status_code == 401  # an enrolment token cannot be used to skip enrolment
    async with client(app) as c:
        secret, codes, me = await enrol_via_login(c, app, "ada")
        assert me["role"] == "admin" and len(codes) == 10
        assert (await c.get("/api/v2/auth/me")).status_code == 200
    async with client(app) as c:  # next login: code required
        r = await password_login(c, "ada")
        assert r.json()["mfa_required"] and not r.json()["enrol"]
        r = await c.post("/api/v2/auth/mfa/verify", json={"mfa_token": r.json()["mfa_token"], "code": codes[0]},
                         headers=UI)
        assert r.status_code == 200
    acts = await audit_actions(app)
    assert any(a == "mfa.enrol" for a, _, _ in acts)
    assert any(a == "auth.login" and d.get("mfa") == "recovery" for a, _, d in acts)


@pytest.mark.asyncio
async def test_non_admin_without_mfa_logs_in_directly(app):
    await make_user(app, "vera", "viewer")
    async with client(app) as c:
        r = await password_login(c, "vera")
        assert r.status_code == 200 and r.json()["me"]["username"] == "vera"


@pytest.mark.asyncio
async def test_mfa_pending_token_not_a_session(app):
    await make_user(app, "ada", "admin")
    async with client(app) as c:
        tok = (await password_login(c, "ada")).json()["mfa_token"]
    async with client(app, Authorization=f"Bearer {tok}") as c:
        assert (await c.get("/api/v2/auth/me")).status_code == 401
        assert (await c.get("/api/v2/flows")).status_code == 401
    async with client(app, Cookie=f"agentos_session={tok}") as c:
        assert (await c.get("/api/v2/auth/me")).status_code == 401


@pytest.mark.asyncio
async def test_mfa_wrong_codes_burn_pending_and_replay_refused(app):
    await make_user(app, "ada", "admin")
    async with client(app) as c:
        secret, _, _ = await enrol_via_login(c, app, "ada")
    async with client(app) as c:
        tok = (await password_login(c, "ada")).json()["mfa_token"]
        for _ in range(5):
            r = await c.post("/api/v2/auth/mfa/verify", json={"mfa_token": tok, "code": "000000"}, headers=UI)
            assert r.status_code == 401
        r = await c.post("/api/v2/auth/mfa/verify", json={"mfa_token": tok, "code": totp_now(secret, app, 1)},
                         headers=UI)
        assert r.status_code == 401  # the pending token is gone after 5 tries
    async with client(app) as c:
        tok = (await password_login(c, "ada")).json()["mfa_token"]
        code = totp_now(secret, app, 1)
        assert (await c.post("/api/v2/auth/mfa/verify", json={"mfa_token": tok, "code": code},
                             headers=UI)).status_code == 200
    async with client(app) as c:  # the same code again (shoulder-surfed): refused
        tok = (await password_login(c, "ada")).json()["mfa_token"]
        r = await c.post("/api/v2/auth/mfa/verify", json={"mfa_token": tok, "code": code}, headers=UI)
        assert r.status_code == 401


@pytest.mark.asyncio
async def test_self_mfa_setup_disable_and_required_rule(app):
    await make_user(app, "vera", "viewer")
    async with client(app) as c:
        me = (await password_login(c, "vera")).json()["me"]
        h = {**UI, "X-AgentOS-CSRF": me["csrf_token"]}
        assert (await c.get("/api/v2/auth/mfa")).json() == {"enrolled": False, "method": None,
                                                            "recovery_codes_left": 0, "required": False}
        secret = (await c.post("/api/v2/auth/mfa/setup", json={}, headers=h)).json()["secret"]
        r = await c.post("/api/v2/auth/mfa/setup/confirm", json={"code": totp_now(secret, app)}, headers=h)
        assert r.status_code == 200 and len(r.json()["recovery_codes"]) == 10
        r = await c.post("/api/v2/auth/mfa/disable", json={"code": "000000"}, headers=h)
        assert r.status_code == 400
        r = await c.post("/api/v2/auth/mfa/disable", json={"code": totp_now(secret, app, 1)}, headers=h)
        assert r.status_code == 200
    await make_user(app, "ada", "admin")
    async with client(app) as c:
        secret, _, me = await enrol_via_login(c, app, "ada")
        h = {**UI, "X-AgentOS-CSRF": me["csrf_token"]}
        assert (await c.get("/api/v2/auth/mfa")).json()["required"] is True
        r = await c.post("/api/v2/auth/mfa/disable", json={"code": totp_now(secret, app, 1)}, headers=h)
        assert r.status_code == 409  # admins cannot turn MFA off while SSO is off


@pytest.mark.asyncio
async def test_self_mfa_setup_refused_for_api_tokens(app):
    v = await make_user(app, "vera", "viewer")
    raw, _ = await app.state.access.create_token(v["id"], "v", 30)
    async with client(app, Authorization=f"Bearer {raw}") as c:
        assert (await c.post("/api/v2/auth/mfa/setup", json={})).status_code == 403


@pytest.mark.asyncio
async def test_admin_resets_user_mfa_audited(app):
    await make_user(app, "ada", "admin")
    async with client(app) as c:
        await enrol_via_login(c, app, "ada")
    ada = await app.state.access.find_user("ada")
    async with client(app, **ADMIN_H) as c:
        r = await c.post(f"/api/v2/users/{ada['id']}/mfa/reset")
        assert r.status_code == 200 and r.json()["reset"] is True
    assert not await app.state.mfa.is_enrolled(ada["id"])
    assert any(a == "mfa.reset" for a, _, _ in await audit_actions(app))
    async with client(app) as c:  # admin: must enrol again at next login
        assert (await password_login(c, "ada")).json()["enrol"] is True


# ------------------------------------------------------------------ sessions (T-42, T-43)


@pytest.mark.asyncio
async def test_login_reissues_session(app):
    await make_user(app, "vera", "viewer")
    async with client(app) as c:
        await password_login(c, "vera")
        first = c.cookies.get("agentos_session")
        await password_login(c, "vera")  # logging in again while presenting the first session
        second = c.cookies.get("agentos_session")
    assert first and second and first != second
    ids = {s["id"] for s in await app.state.access.store.sessions.list()}
    assert hashlib.sha256(first.encode()).hexdigest() not in ids  # the presented session was revoked
    assert hashlib.sha256(second.encode()).hexdigest() in ids


@pytest.mark.asyncio
async def test_sso_login_reissues_and_logout_kills_server_session(app):
    await configure_oidc(app)
    async with client(app) as c:
        await sso_login(c, app)
        first = c.cookies.get("agentos_session")
        await sso_login(c, app)
        second = c.cookies.get("agentos_session")
        assert first != second
        me = (await c.get("/api/v2/auth/me")).json()
        r = await c.post("/api/v2/auth/logout", headers={**UI, "X-AgentOS-CSRF": me["csrf_token"]})
        assert r.status_code == 200
    for raw in (first, second):
        async with client(app, Cookie=f"agentos_session={raw}") as c:
            assert (await c.get("/api/v2/auth/me")).status_code == 401
