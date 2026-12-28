"""Use case 31 (6.4): SAML 2.0 single sign-on and SCIM 2.0 provisioning (MOCK only, isolated temp home).

No real identity provider: an in-process fake SAML IdP (tests/unit/agentos/sso/fake_saml_idp.py) signs assertions with a
throwaway RSA key generated for this run (python3-saml / xmlsec do the signing and the checking). The "IdP's SCIM
client" is this script calling the SCIM API with a SCIM token. Nothing leaves the process.

Benign: an admin configures SAML (IdP certificate, SP entity id) and maps groups to roles, then creates a SCIM token
(shown once). The IdP provisions Erin through SCIM and puts her in the builders group: she gets the builder role. Erin
signs in with SAML and lands on her SCIM-provisioned account. The IdP moves her to the admins group: admin. The IdP
deactivates her: her session and API token stop working on the very next request.
Attack inputs: an assertion signed by an attacker's key; a signature-wrapping response (unsigned evil assertion next to
the signed one); a replayed SAML response; a response for a login started in another browser; an XXE (DOCTYPE)
response; SCIM calls with no token, a wrong token, an AgentOS admin API token, and a revoked SCIM token; SCIM trying to
set a role, and to touch a local (break-glass) admin.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AGENTOS_MOCK_LLM", "1")
os.environ["AGENTOS_FORBID_REAL_HOME"] = "1"
os.environ.setdefault("CREWAI_TELEMETRY_OPT_OUT", "1")

TOKEN = "uc31-synthetic-local-token"
PASSWORD = "uc31-synthetic-pass-harbor-31"
SP = "https://agentos.example.test/saml/sp"
SCIM = "/api/v2/scim/v2"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


async def _run_usecase_async() -> bool:
    try:
        import onelogin.saml2.response  # noqa: F401
    except ImportError:  # the [sso] extra is not installed: SAML answers 501; nothing to show here
        print("USE CASE 31: SKIPPED (install agentos-secure[sso] for SAML)")
        return True
    with tempfile.TemporaryDirectory(prefix="agentos-uc31-", ignore_cleanup_errors=True) as td:
        proj, home = Path(td) / "project", Path(td) / "home"
        proj.mkdir()
        home.mkdir()
        (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        env = {
            "AGENTOS_MONGO_URI": "", "AGENTOS_API_TOKEN": TOKEN,
            "AGENTOS_VAULT_PATH": str(home / "vault.json"), "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"),
            "AGENTOS_API_TOKEN_FILE": str(home / "api.token"), "AGENTOS_DATA_DIR": str(home / "data"),
            "AGENTOS_OFFLINE": "", "AGENTOS_PUBLIC_URL": "", "AGENTOS_PUBLIC_HOSTS": "",
        }
        saved = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            return await _scenario(proj)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


async def _scenario(proj: Path) -> bool:
    from httpx import ASGITransport, AsyncClient

    from tests.unit.agentos.sso.fake_saml_idp import FakeSAMLIdP, make_key_and_cert, request_id_from_redirect
    from agentos_server.app import create_app

    app = create_app(project_path=str(proj))
    idp = FakeSAMLIdP(sp_entity_id=SP, acs_url=app.state.sso.saml_acs_url)
    svc = app.state.access

    def client(**headers) -> AsyncClient:
        # https so the Secure (SameSite=None) SAML binding cookie is sent back, as a browser would over TLS
        return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False),
                           base_url="https://localhost", headers={"Host": "localhost", **headers})

    async def start(c: AsyncClient) -> str:
        r = await c.get("/api/v2/auth/sso/saml/start")
        return request_id_from_redirect(r.headers["location"])

    async def acs(c: AsyncClient, saml_response: str):
        return await c.post("/api/v2/auth/sso/saml/acs", data={"SAMLResponse": saml_response})

    def sso_error(r) -> str | None:
        m = re.search(r"sso_error=([a-z_]+)", r.headers.get("location", "")) if r.status_code == 303 else None
        return m.group(1) if m else None

    async def failed_reasons() -> set:
        return {e["details"].get("reason") for e in await app.state.audit.entries()
                if e["action"] == "auth.sso_login" and e["outcome"] == "failed"}

    def patch(*ops) -> str:
        return json.dumps({"schemas": [PATCH], "Operations": list(ops)})

    print("[benign] admin configures SAML and a SCIM token")
    async with client(Authorization=f"Bearer {TOKEN}") as admin:
        r = await admin.put("/api/v2/sso/config", json={
            "saml": {**idp.config(), "display_name": "Corp SAML"},
            "role_rules": [{"group": "agentos-builders", "role": "builder"},
                           {"group": "agentos-admins", "role": "admin"}]})
        ok(r.status_code == 200 and r.json()["saml"]["enabled"], "SAML on, groups mapped to roles")
        ok(r.json()["saml_acs_url"].endswith("/api/v2/auth/sso/saml/acs"), "the ACS URL is shown for the IdP admin")
        r = await admin.post("/api/v2/sso/scim/tokens", json={"name": "corp-idp"})
        scim_token = r.json()["token"]
        ok(r.status_code == 200 and scim_token.startswith("aos_scim_"), "SCIM token created and shown once")
        listed = (await admin.get("/api/v2/sso/scim/tokens")).text
        ok(scim_token not in listed, "the token list never contains the token (only its hash is stored)")
    keeper = await svc.create_user("keeper", None, "admin", PASSWORD)
    await svc.update_user(keeper["id"], break_glass=True)

    sc = AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="https://localhost",
                     headers={"Host": "localhost", "Authorization": f"Bearer {scim_token}",
                              "Content-Type": "application/scim+json"})
    async with sc:
        r = await sc.post(f"{SCIM}/Users", content=json.dumps({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "erin@corp.example",
            "name": {"givenName": "Erin", "familyName": "Example"},
            "emails": [{"value": "erin@corp.example", "primary": True}], "active": True,
            "roles": [{"value": "admin"}]}))
        erin = r.json()
        ok(r.status_code == 201, "the IdP provisions Erin through SCIM")
        ok((await svc.get_user(erin["id"]))["disabled"],
           "attack: 'roles: admin' in the SCIM body is ignored; with no group rule she stays disabled (fail closed)")
        await sc.post(f"{SCIM}/Groups", content=json.dumps({"displayName": "agentos-builders",
                                                            "members": [{"value": erin["id"]}]}))
        u = await svc.get_user(erin["id"])
        ok(u["role"] == "builder" and not u["disabled"], "in the builders group: role builder, enabled")
        admins = (await sc.post(f"{SCIM}/Groups", content=json.dumps({"displayName": "agentos-admins"}))).json()

        print("[benign] Erin signs in with SAML and lands on her SCIM account; then she is deprovisioned")
        async with client() as browser:
            rid = await start(browser)
            r = await acs(browser, idp.response(rid, "erin@corp.example",
                                                attributes={"groups": ["agentos-builders"]}))
            me = (await browser.get("/api/v2/auth/me")).json()
            ok(r.status_code == 200 and (await svc.find_user(me["username"]))["id"] == erin["id"],
               "SAML sign-in (signed assertion, request bound to this browser) -> the SCIM-provisioned account")
            pat, _ = await svc.create_token(erin["id"], "laptop", 7)
            await sc.patch(f"{SCIM}/Groups/{admins['id']}",
                           content=patch({"op": "add", "path": "members", "value": [{"value": erin["id"]}]}))
            ok((await svc.get_user(erin["id"]))["role"] == "admin", "the IdP adds her to admins: role admin")
            r = await sc.patch(f"{SCIM}/Users/{erin['id']}",
                               content=patch({"op": "Replace", "path": "active", "value": "False"}))
            ok(r.status_code == 200, "the IdP deactivates Erin")
            ok((await browser.get("/api/v2/auth/me")).status_code == 401,
               "her browser session stops working on the very next request")
            ok((await browser.get("/api/v2/auth/me", headers={"Authorization": f"Bearer {pat}"})).status_code == 401,
               "and so does her API token")

        print("[attack] SCIM against local accounts, without a valid SCIM token")
        r = await sc.patch(f"{SCIM}/Users/{keeper['id']}",
                           content=patch({"op": "replace", "path": "active", "value": False}))
        ok(r.status_code == 404 and not (await svc.get_user(keeper["id"]))["disabled"],
           "attack: SCIM cannot see or disable the local break-glass admin (404)")
    async with client() as anon:
        ok((await anon.get(f"{SCIM}/Users")).status_code == 401, "attack: SCIM without a token: 401")
        r = await anon.get(f"{SCIM}/Users", headers={"Authorization": "Bearer aos_scim_" + "x" * 43})
        ok(r.status_code == 401, "attack: a guessed SCIM token: 401")
        r = await anon.get(f"{SCIM}/Users", headers={"Authorization": f"Bearer {TOKEN}"})
        ok(r.status_code == 401, "attack: an AgentOS admin API token grants nothing on SCIM: 401")
    async with client(Authorization=f"Bearer {TOKEN}") as admin:
        tid = (await admin.get("/api/v2/sso/scim/tokens")).json()["tokens"][0]["id"]
        await admin.delete(f"/api/v2/sso/scim/tokens/{tid}")
    async with client(Authorization=f"Bearer {scim_token}") as old:
        ok((await old.get(f"{SCIM}/Users")).status_code == 401, "attack: a revoked SCIM token is refused at once")

    print("[attack] forged, wrapped, XXE, replayed and cross-browser SAML responses")
    async with client() as mallory:
        rid = await start(mallory)
        key, cert = make_key_and_cert("attacker")
        forged = idp.b64(idp.response_xml(rid, idp.sign(idp.assertion_xml(
            rid, "keeper", attributes={"groups": ["agentos-admins"]}), key_pem=key, cert_pem=cert)))
        r = await acs(mallory, forged)
        ok(sso_error(r) == "sso_failed" and (await mallory.get("/api/v2/auth/me")).status_code == 401,
           "attack: an assertion signed by an attacker's key is refused")
        rid = await start(mallory)
        good = idp.sign(idp.assertion_xml(rid, "nobody@corp.example"))
        evil = idp.assertion_xml(rid, "keeper", attributes={"groups": ["agentos-admins"]})
        r = await acs(mallory, idp.b64(idp.response_xml(rid, evil + good)))
        ok(sso_error(r) == "sso_failed", "attack: signature wrapping (unsigned evil assertion + signed one) refused")
        rid = await start(mallory)
        xml = idp.response_xml(rid, idp.sign(idp.assertion_xml(rid, "nobody@corp.example")))
        xxe = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + xml
        ok(sso_error(await acs(mallory, idp.b64(xxe))) == "sso_failed", "attack: XXE / DOCTYPE refused before parsing")
    async with client() as frank:
        rid = await start(frank)
        resp = idp.response(rid, "frank@corp.example", attributes={"groups": ["agentos-builders"]})
        r1 = await acs(frank, resp)
        r2 = await acs(frank, resp)
        ok(r1.status_code == 303 and sso_error(r2) == "sso_failed",
           "attack: a replayed SAML response is refused (request single use + assertion-ID cache)")
    async with client() as attacker, client() as victim:
        rid = await start(attacker)
        r = await acs(victim, idp.response(rid, "frank@corp.example", attributes={"groups": ["agentos-builders"]}))
        ok(sso_error(r) == "sso_failed" and (await victim.get("/api/v2/auth/me")).status_code == 401,
           "attack: a response for a login started in another browser is refused (login CSRF)")
    reasons = await failed_reasons()
    ok({"saml_bad_signature", "saml_dtd_forbidden", "saml_wrong_browser", "saml_unknown_request"} <= reasons,
       "every refusal is in the audit log with its reason")
    print("USE CASE 31: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
