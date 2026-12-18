"""6.4 Part B through the real app (MOCK: file storage in a temp dir, in-process fake SAML IdP, throwaway keys).

SAML login end to end (JIT, role mapping, binding cookie attributes, forged / replayed / other-browser responses, the
ACS ignoring sessions and API tokens), SCIM tokens (shown once, hashed, revocable, never from an API token), SCIM
authentication (no token, wrong, revoked, AgentOS token, session), deprovisioning ending access within one request,
SCIM unable to set roles or touch local / break-glass users, group changes updating roles, the last-admin guard, SCIM
users linked at SAML login, and AGENTOS_PUBLIC_HOSTS applying to /api/v2/scim/* only. Threats: docs/evidence/6.4.md
T-50 .. T-57.
"""

from __future__ import annotations

import json
import re

import pytest
from httpx import ASGITransport, AsyncClient

from agentos.security.access import passwords as pw

pytest.importorskip("onelogin.saml2.response")

from tests.unit.agentos.sso.fake_saml_idp import FakeSAMLIdP, make_key_and_cert, request_id_from_redirect  # noqa: E402

LEGACY = "saml-scim-test-legacy-token"
PASSWORD = "violet-harbor-lantern-42"
UI = {"Origin": "https://localhost", "Host": "localhost"}
ADMIN_H = {"Authorization": f"Bearer {LEGACY}"}
SP = "https://agentos.example.test/saml/sp"
SCIM = "/api/v2/scim/v2"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
RULES = [{"group": "agentos-builders", "role": "builder"}, {"group": "agentos-admins", "role": "admin"}]


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_V1_NO_AUTH", raising=False)
    monkeypatch.delenv("AGENTOS_PUBLIC_HOSTS", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def app(project):
    from agentos_server.app import create_app

    a = create_app(str(project))
    a.state.saml_idp = FakeSAMLIdP(sp_entity_id=SP, acs_url=a.state.sso.saml_acs_url)
    return a


def client(app, host: str = "localhost", **headers) -> AsyncClient:
    # https: the SAML binding cookie is Secure (SameSite=None), so the test client must speak https to send it back.
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url=f"https://{host}",
                       headers={"Host": host, **headers})


async def configure(app, **extra):
    cfg = {"saml": app.state.saml_idp.config(), "role_rules": RULES, "jit_create": True, **extra}
    async with client(app, **ADMIN_H) as c:
        r = await c.put("/api/v2/sso/config", json=cfg)
        assert r.status_code == 200, r.text
        return r.json()


async def saml_start(c) -> tuple[str, str]:
    r = await c.get("/api/v2/auth/sso/saml/start")
    assert r.status_code == 302, r.text
    return request_id_from_redirect(r.headers["location"]), r.headers.get("set-cookie", "")


async def acs(c, saml_response: str, **headers):
    return await c.post("/api/v2/auth/sso/saml/acs", data={"SAMLResponse": saml_response}, headers=headers)


def sso_error(r) -> str | None:
    if r.status_code != 303:
        return None
    m = re.search(r"sso_error=([a-z_]+)", r.headers["location"])
    return m.group(1) if m else None


async def audit_actions(app) -> list[tuple[str, str, str, dict]]:
    return [(e["action"], e["outcome"], e.get("actor"), e.get("details") or {}) for e in await app.state.audit.entries()]


async def scim_token(app, name="okta") -> str:
    async with client(app, **ADMIN_H) as c:
        r = await c.post("/api/v2/sso/scim/tokens", json={"name": name})
        assert r.status_code == 200, r.text
        return r.json()["token"]


def scim_client(app, token: str, host: str = "localhost") -> AsyncClient:
    return client(app, host, Authorization=f"Bearer {token}", **{"Content-Type": "application/scim+json"})


async def scim_user(c, user_name="alice@corp.test", **body):
    r = await c.post(f"{SCIM}/Users", content=json.dumps({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": user_name,
        "name": {"givenName": "Alice", "familyName": "Example"}, "emails": [{"value": user_name, "primary": True}],
        "active": True, **body}))
    assert r.status_code == 201, r.text
    return r.json()


async def scim_group(c, name, members):
    r = await c.post(f"{SCIM}/Groups", content=json.dumps({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": name,
        "members": [{"value": m} for m in members]}))
    assert r.status_code == 201, r.text
    return r.json()


def patch(*ops) -> str:
    return json.dumps({"schemas": [PATCH], "Operations": list(ops)})


# ------------------------------------------------------------------ SAML end to end


@pytest.mark.asyncio
async def test_saml_login_jit_role_and_session(app):
    await configure(app)
    idp = app.state.saml_idp
    async with client(app) as c:
        rid, cookie = await saml_start(c)
        low = cookie.lower()
        assert "agentos_saml_bind=" in low and "samesite=none" in low and "secure" in low and "httponly" in low
        assert "path=/api/v2/auth/sso/saml/acs" in low
        r = await acs(c, idp.response(rid, "alice@corp.test", attributes={"groups": ["agentos-builders"]}))
        assert r.status_code == 200 and "url=/" in r.text, r.text
        assert "agentos_session" in r.headers.get("set-cookie", "")
        me = (await c.get("/api/v2/auth/me")).json()
    assert me["role"] == "builder" and me["kind"] == "session"
    user = await app.state.access.find_user(me["username"])
    assert user["sso"]["provider"] == "saml" and user["password_hash"] == "!"
    acts = await audit_actions(app)
    assert any(a == "auth.sso_login" and o == "ok" and d.get("provider") == "saml" for a, o, _, d in acts)


@pytest.mark.asyncio
async def test_saml_acs_attacks_get_no_session_and_are_audited(app):
    await configure(app)
    idp = app.state.saml_idp
    async with client(app) as c:
        # forged signature
        rid, _ = await saml_start(c)
        key, cert = make_key_and_cert("attacker")
        forged = idp.b64(idp.response_xml(rid, idp.sign(idp.assertion_xml(rid, "admin@corp.test", attributes={
            "groups": ["agentos-admins"]}), key_pem=key, cert_pem=cert)))
        r = await acs(c, forged)
        assert sso_error(r) == "sso_failed" and "agentos_session" not in r.headers.get("set-cookie", "")
        # replay of a response that already logged in
        rid, _ = await saml_start(c)
        good = idp.response(rid, attributes={"groups": ["agentos-builders"]})
        assert (await acs(c, good)).status_code == 200
        r = await acs(c, good)
        assert sso_error(r) == "sso_failed"
    # another browser (no binding cookie) cannot finish a login it did not start
    async with client(app) as victim, client(app) as attacker:
        rid, _ = await saml_start(attacker)
        r = await acs(victim, idp.response(rid, "attacker@corp.test", attributes={"groups": ["agentos-builders"]}))
        assert sso_error(r) == "sso_failed" and "agentos_session" not in r.headers.get("set-cookie", "")
    reasons = [d.get("reason") for a, o, _, d in await audit_actions(app) if a == "auth.sso_login" and o == "failed"]
    assert {"saml_bad_signature", "saml_unknown_request", "saml_wrong_browser"} <= set(reasons), reasons


@pytest.mark.asyncio
async def test_saml_acs_ignores_session_and_api_token(app):
    await configure(app)
    async with client(app, **ADMIN_H) as c:
        r = await c.post("/api/v2/auth/sso/saml/acs", data={"x": "1"})
        assert sso_error(r) == "sso_failed" and "agentos_session" not in r.headers.get("set-cookie", "")
        r = await c.post("/api/v2/auth/sso/saml/acs", json={"SAMLResponse": "x"})
        assert sso_error(r) == "sso_failed"


@pytest.mark.asyncio
async def test_saml_start_when_disabled(app):
    async with client(app) as c:
        r = await c.get("/api/v2/auth/sso/saml/start")
    assert sso_error(r) == "saml_disabled"


@pytest.mark.asyncio
async def test_saml_config_refuses_private_key_as_certificate(app):
    key, _ = make_key_and_cert()
    async with client(app, **ADMIN_H) as c:
        r = await c.put("/api/v2/sso/config", json={"saml": {**app.state.saml_idp.config(), "idp_x509_cert": key}})
        assert r.status_code == 400 and "never a private key" in r.text
        cfg = (await c.get("/api/v2/sso/config")).json()
    assert cfg["saml_acs_url"].endswith("/api/v2/auth/sso/saml/acs")


# ------------------------------------------------------------------ SCIM tokens (T-55)


@pytest.mark.asyncio
async def test_scim_token_shown_once_and_stored_hashed(app, project):
    raw = await scim_token(app)
    assert raw.startswith("aos_scim_") and len(raw) > 40
    async with client(app, **ADMIN_H) as c:
        listed = (await c.get("/api/v2/sso/scim/tokens")).json()
    assert listed["scim_base_url"].endswith("/api/v2/scim/v2")
    assert [t["name"] for t in listed["tokens"]] == ["okta"]
    assert raw not in json.dumps(listed) and "hash" not in listed["tokens"][0]
    stored = (project / ".agentos" / "state" / "access_scim_tokens.json").read_text(encoding="utf-8")
    assert raw not in stored and raw[len("aos_scim_"):][:12] not in stored  # no part of the token at rest
    acts = await audit_actions(app)
    assert any(a == "sso.scim_token_create" and raw not in json.dumps(d) for a, _, _, d in acts)


@pytest.mark.asyncio
async def test_scim_token_not_creatable_with_an_api_token(app):
    raw_pat, _ = await app.state.access.create_token(
        (await app.state.access.create_user("adm", None, "admin", PASSWORD))["id"], "ci", 7)
    async with client(app, Authorization=f"Bearer {raw_pat}") as c:
        r = await c.post("/api/v2/sso/scim/tokens", json={"name": "x"})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_scim_bad_token(app):
    raw = await scim_token(app)
    adm = await app.state.access.create_user("adm", None, "admin", PASSWORD)
    raw_pat, _ = await app.state.access.create_token(adm["id"], "ci", 7)
    session = await app.state.access.create_session(await app.state.access.get_user(adm["id"]))
    cases = {"none": {}, "wrong": {"Authorization": "Bearer aos_scim_" + "A" * 43},
             "agentos_legacy": ADMIN_H, "agentos_pat": {"Authorization": f"Bearer {raw_pat}"},
             "basic": {"Authorization": "Basic " + raw}}
    async with client(app) as c:
        for label, h in cases.items():
            r = await c.get(f"{SCIM}/Users", headers=h)
            assert r.status_code == 401 and "WWW-Authenticate" in r.headers, (label, r.status_code)
            assert r.json()["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]
        c.cookies.set("agentos_session", session)
        r = await c.post(f"{SCIM}/Users", content=json.dumps({"userName": "x@y.z"}), headers=UI)
        assert r.status_code == 401
    async with client(app, **ADMIN_H) as c:
        tid = (await c.get("/api/v2/sso/scim/tokens")).json()["tokens"][0]["id"]
        assert (await c.delete(f"/api/v2/sso/scim/tokens/{tid}")).json()["revoked"] is True
    async with scim_client(app, raw) as c:
        assert (await c.get(f"{SCIM}/Users")).status_code == 401  # revoked: refused at once


# ------------------------------------------------------------------ SCIM provisioning (T-56, T-57)


@pytest.mark.asyncio
async def test_scim_deprovision_ends_access_within_one_request(app):
    await configure(app)
    raw = await scim_token(app)
    svc = app.state.access
    async with scim_client(app, raw) as c:
        u = await scim_user(c)
        await scim_group(c, "agentos-builders", [u["id"]])
    user = await svc.get_user(u["id"])
    assert user["role"] == "builder" and not user["disabled"]
    session = await svc.create_session(user)
    pat, _ = await svc.create_token(u["id"], "laptop", 7)
    async with client(app) as c:
        c.cookies.set("agentos_session", session)
        assert (await c.get("/api/v2/auth/me")).status_code == 200
        assert (await c.get("/api/v2/auth/me", headers={"Authorization": f"Bearer {pat}"})).status_code == 200
        async with scim_client(app, raw) as s:  # Entra ID style: "False" as a string
            r = await s.patch(f"{SCIM}/Users/{u['id']}", content=patch({"op": "Replace", "path": "active",
                                                                         "value": "False"}))
            assert r.status_code == 200 and r.json()["active"] is False, r.text
        # the very next request with the old session and the old API token is refused
        assert (await c.get("/api/v2/auth/me")).status_code == 401
        assert (await c.get("/api/v2/auth/me", headers={"Authorization": f"Bearer {pat}"})).status_code == 401
    assert (await svc.get_user(u["id"]))["disabled"] is True
    acts = await audit_actions(app)
    assert ("user.disable", "ok", "scim:okta", {"via": "scim", "reason": "inactive",
                                                "sessions_and_tokens_revoked": True}) in acts


@pytest.mark.asyncio
async def test_scim_delete_user_ends_access_and_hides_user(app):
    await configure(app)
    raw = await scim_token(app)
    svc = app.state.access
    async with scim_client(app, raw) as c:
        u = await scim_user(c)
        await scim_group(c, "agentos-builders", [u["id"]])
        session = await svc.create_session(await svc.get_user(u["id"]))
        r = await c.delete(f"{SCIM}/Users/{u['id']}")
        assert r.status_code == 204
        assert (await c.get(f"{SCIM}/Users/{u['id']}")).status_code == 404
        assert (await c.get(f"{SCIM}/Groups")).json()["Resources"][0]["members"] == []
    async with client(app) as c:
        c.cookies.set("agentos_session", session)
        assert (await c.get("/api/v2/auth/me")).status_code == 401
    assert (await svc.get_user(u["id"]))["disabled"] is True  # kept for the audit trail
    assert any(a == "user.deprovision" and actor == "scim:okta" for a, _, actor, _ in await audit_actions(app))


@pytest.mark.asyncio
async def test_scim_cannot_set_role(app):
    await configure(app)  # no default role
    raw = await scim_token(app)
    svc = app.state.access
    async with scim_client(app, raw) as c:
        u = await scim_user(c, roles=[{"value": "admin", "primary": True}], entitlements=[{"value": "admin"}],
                            password="Hunter2-not-used-xx")
        # no group rule matches and there is no default role: created, but disabled (fail closed)
        user = await svc.get_user(u["id"])
        assert user["disabled"] is True and user["role"] == "viewer" and user["password_hash"] == "!"
        await scim_group(c, "agentos-builders", [u["id"]])
        for body in (patch({"op": "replace", "path": "roles", "value": [{"value": "admin"}]}),
                     patch({"op": "replace", "value": {"roles": [{"value": "admin"}], "break_glass": True}}),
                     patch({"op": "add", "path": "urn:ietf:params:scim:schemas:core:2.0:User:roles",
                            "value": [{"value": "admin"}]})):
            r = await c.patch(f"{SCIM}/Users/{u['id']}", content=body)
            assert r.status_code == 200, r.text
        r = await c.put(f"{SCIM}/Users/{u['id']}", content=json.dumps({"userName": "alice@corp.test",
                                                                         "roles": [{"value": "admin"}]}))
        assert r.status_code == 200
    user = await svc.get_user(u["id"])
    assert user["role"] == "builder" and not user["disabled"] and not user.get("break_glass")


@pytest.mark.asyncio
async def test_scim_group_changes_update_roles(app):
    await configure(app)
    raw = await scim_token(app)
    svc = app.state.access
    await svc.create_user("root", None, "admin", PASSWORD)  # another admin, so the SCIM admin may be demoted
    async with scim_client(app, raw) as c:
        u = await scim_user(c)
        b = await scim_group(c, "agentos-builders", [u["id"]])
        assert (await svc.get_user(u["id"]))["role"] == "builder"
        a = await scim_group(c, "agentos-admins", [])
        r = await c.patch(f"{SCIM}/Groups/{a['id']}", content=patch(
            {"op": "add", "path": "members", "value": [{"value": u["id"]}]}))
        assert r.status_code == 200 and r.json()["members"][0]["value"] == u["id"]
        assert (await svc.get_user(u["id"]))["role"] == "admin"
        r = await c.patch(f"{SCIM}/Groups/{a['id']}", content=patch(
            {"op": "remove", "path": f'members[value eq "{u["id"]}"]'}))
        assert r.status_code == 200
        assert (await svc.get_user(u["id"]))["role"] == "builder"
        r = await c.patch(f"{SCIM}/Groups/{b['id']}", content=patch(
            {"op": "replace", "path": "displayName", "value": "renamed"}))
        assert r.status_code == 200
        assert (await svc.get_user(u["id"]))["disabled"] is True  # no rule matches any more, no default role
        r = await c.patch(f"{SCIM}/Groups/{b['id']}", content=patch(
            {"op": "replace", "value": {"displayName": "agentos-builders"}}))
        assert r.status_code == 200
        user = await svc.get_user(u["id"])
        assert user["role"] == "builder" and not user["disabled"]
        assert (await c.delete(f"{SCIM}/Groups/{b['id']}")).status_code == 204
        assert (await svc.get_user(u["id"]))["disabled"] is True
        assert (await c.get(f"{SCIM}/Users/{u['id']}")).json()["groups"] == []
    acts = await audit_actions(app)
    assert ("user.role_change", "ok", "scim:okta", {"from": "builder", "to": "admin", "via": "scim"}) in acts


@pytest.mark.asyncio
async def test_scim_cannot_touch_local_or_break_glass_users(app):
    await configure(app)
    raw = await scim_token(app)
    svc = app.state.access
    local = await svc.create_user("local-admin", None, "admin", PASSWORD)
    bg = await svc.create_user("breakglass", None, "admin", PASSWORD)
    await svc.update_user(bg["id"], break_glass=True, email="alice@corp.test")
    async with scim_client(app, raw) as c:
        for uid in (local["id"], bg["id"]):
            assert (await c.get(f"{SCIM}/Users/{uid}")).status_code == 404
            assert (await c.patch(f"{SCIM}/Users/{uid}", content=patch(
                {"op": "replace", "path": "active", "value": False}))).status_code == 404
            assert (await c.put(f"{SCIM}/Users/{uid}", content=json.dumps({"userName": "x"}))).status_code == 404
            assert (await c.delete(f"{SCIM}/Users/{uid}")).status_code == 404
        r = await c.post(f"{SCIM}/Groups", content=json.dumps({"displayName": "agentos-admins",
                                                                "members": [{"value": local["id"]}]}))
        assert r.status_code == 400
        lst = (await c.get(f"{SCIM}/Users", params={"filter": 'userName eq "local-admin"'})).json()
        assert lst["totalResults"] == 0
        # a SCIM user with the break-glass user's email is a separate account
        u = await scim_user(c, "alice@corp.test")
        assert u["id"] not in (local["id"], bg["id"])
    for uid in (local["id"], bg["id"]):
        after = await svc.get_user(uid)
        assert after["role"] == "admin" and not after["disabled"]


@pytest.mark.asyncio
async def test_scim_last_admin_is_never_disabled(app):
    await configure(app)
    raw = await scim_token(app)
    async with scim_client(app, raw) as c:
        u = await scim_user(c)
        await scim_group(c, "agentos-admins", [u["id"]])
        assert (await app.state.access.get_user(u["id"]))["role"] == "admin"
        r = await c.patch(f"{SCIM}/Users/{u['id']}", content=patch({"op": "replace", "value": {"active": False}}))
        assert r.status_code == 409 and r.json()["scimType"] == "mutability"
        assert (await c.delete(f"{SCIM}/Users/{u['id']}")).status_code == 409
    assert not (await app.state.access.get_user(u["id"]))["disabled"]


@pytest.mark.asyncio
async def test_scim_filters_pagination_and_errors(app):
    await configure(app)
    raw = await scim_token(app)
    async with scim_client(app, raw) as c:
        u = await scim_user(c, "Bob@Corp.test", externalId="ext-1")
        await scim_user(c, "carol@corp.test")
        r = await c.get(f"{SCIM}/Users", params={"filter": 'userName eq "bob@corp.test"'})
        assert r.json()["Resources"][0]["id"] == u["id"]
        assert (await c.get(f"{SCIM}/Users", params={"filter": 'externalId eq "ext-1"'})).json()["totalResults"] == 1
        pg = (await c.get(f"{SCIM}/Users", params={"startIndex": 2, "count": 1})).json()
        assert pg["totalResults"] == 2 and pg["itemsPerPage"] == 1 and pg["startIndex"] == 2
        assert (await c.get(f"{SCIM}/Users", params={"filter": 'title co "x"'})).json()["scimType"] == "invalidFilter"
        r = await c.post(f"{SCIM}/Users", content=json.dumps({"userName": "BOB@corp.test"}))
        assert r.status_code == 409 and r.json()["scimType"] == "uniqueness"
        assert (await c.post(f"{SCIM}/Users", content=b"{not json")).status_code == 400
        assert (await c.patch(f"{SCIM}/Users/{u['id']}", content=json.dumps({"op": "x"}))).status_code == 400
        assert (await c.get(f"{SCIM}/ServiceProviderConfig")).json()["patch"]["supported"] is True


@pytest.mark.asyncio
async def test_scim_user_links_on_saml_login(app):
    await configure(app)
    raw = await scim_token(app)
    async with scim_client(app, raw) as c:
        u = await scim_user(c, "alice@corp.test")
        await scim_group(c, "agentos-builders", [u["id"]])
    before = len(await app.state.access.list_users())
    idp = app.state.saml_idp
    async with client(app) as c:
        rid, _ = await saml_start(c)
        r = await acs(c, idp.response(rid, "alice@corp.test", attributes={"groups": ["agentos-builders"]}))
        assert r.status_code == 200, r.text
        me = (await c.get("/api/v2/auth/me")).json()
    assert (await app.state.access.find_user(me["username"]))["id"] == u["id"]
    assert len(await app.state.access.list_users()) == before


@pytest.mark.asyncio
async def test_scim_reachable_on_public_host_only(app, monkeypatch):
    monkeypatch.setenv("AGENTOS_PUBLIC_HOSTS", "scim.example.com")
    raw = await scim_token(app)
    async with scim_client(app, raw, host="scim.example.com") as c:
        assert (await c.get(f"{SCIM}/Users")).status_code == 200
    async with client(app, host="scim.example.com", **ADMIN_H) as c:
        assert (await c.get("/api/v2/sso/config")).status_code == 400  # every other route: localhost only
        assert (await c.get(f"{SCIM}/Users")).status_code == 401  # AgentOS token on SCIM: refused
