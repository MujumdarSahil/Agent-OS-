"""Use case 30 (6.4): enterprise sign-in with OpenID Connect SSO and local MFA (MOCK only, isolated temp home).

No real identity provider: an in-process fake OIDC provider (tests/unit/agentos/sso/fake_idp.py) signs ID tokens with a
throwaway RSA key generated for this run. Nothing leaves the process.

Benign: an admin configures OIDC (client secret write-only, into the vault) and maps IdP groups to roles; Bob signs in
through the provider and gets an account (JIT) with the builder role from his group; Carol (admins group) gets admin;
the break-glass admin signs in with a password plus a TOTP second factor (enrolled at that login), and the login is
audited as break-glass.
Attack inputs: an ID token signed by an attacker's key (refused, audited); login CSRF, a code + state from the
attacker's browser replayed in the victim's browser (refused); a replayed callback (state is single-use); a local
password account that is not break-glass while SSO is on (refused); the same TOTP code used twice (refused); the
pending MFA token used as a session (refused).
"""

from __future__ import annotations

import asyncio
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

TOKEN = "uc30-synthetic-local-token"
PASSWORD = "uc30-synthetic-pass-harbor-30"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


async def _run_usecase_async() -> bool:
    try:
        import joserfc  # noqa: F401
    except ImportError:  # the [sso] extra is not installed: SSO answers 501; nothing to show here
        print("USE CASE 30: SKIPPED (install agentos-secure[sso] for OIDC)")
        return True
    with tempfile.TemporaryDirectory(prefix="agentos-uc30-", ignore_cleanup_errors=True) as td:
        proj, home = Path(td) / "project", Path(td) / "home"
        proj.mkdir()
        home.mkdir()
        (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        env = {
            "AGENTOS_MONGO_URI": "", "AGENTOS_API_TOKEN": TOKEN,
            "AGENTOS_VAULT_PATH": str(home / "vault.json"), "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"),
            "AGENTOS_API_TOKEN_FILE": str(home / "api.token"), "AGENTOS_DATA_DIR": str(home / "data"),
            "AGENTOS_OFFLINE": "", "AGENTOS_PUBLIC_URL": "",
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
    import pyotp
    from httpx import ASGITransport, AsyncClient
    from joserfc.jwk import RSAKey

    from tests.unit.agentos.sso.fake_idp import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeOIDCProvider
    from agentos_server.app import create_app

    app = create_app(project_path=str(proj))
    idp = FakeOIDCProvider()
    app.state.sso.http = idp  # the IdP's discovery, JWKS and token endpoints are answered in process

    def client(**headers) -> AsyncClient:
        return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False),
                           base_url="http://localhost", headers={"Host": "localhost", **headers})

    async def sso_login(c: AsyncClient, **claims):
        r = await c.get("/api/v2/auth/sso/oidc/start")
        code, state, _ = idp.authorize(r.headers["location"], **claims)
        return await c.get("/api/v2/auth/sso/oidc/callback", params={"code": code, "state": state}), (code, state)

    def sso_error(r) -> str | None:
        m = re.search(r"sso_error=([a-z_]+)", r.headers.get("location", "")) if r.status_code == 303 else None
        return m.group(1) if m else None

    async def audit(action: str) -> list[dict]:
        return [e for e in await app.state.audit.entries() if e["action"] == action]

    print("[benign] admin configures OIDC; users sign in through the provider")
    async with client(Authorization=f"Bearer {TOKEN}") as admin:
        r = await admin.put("/api/v2/sso/oidc/client-secret", json={"client_secret": CLIENT_SECRET})
        ok(r.status_code == 200, "the client secret goes to the vault")
        r = await admin.put("/api/v2/sso/config", json={
            "oidc": {"enabled": True, "issuer": ISSUER, "client_id": CLIENT_ID, "display_name": "Corp SSO"},
            "role_rules": [{"group": "agentos-builders", "role": "builder"},
                           {"group": "agentos-admins", "role": "admin"}],
            "jit_create": True})
        ok(r.status_code == 200 and r.json()["oidc"]["has_client_secret"], "OIDC on, groups mapped to roles")
        ok(CLIENT_SECRET not in r.text, "the config API never returns the client secret")
        keeper = await app.state.access.create_user("keeper", None, "admin", PASSWORD)
        await app.state.access.update_user(keeper["id"], break_glass=True)
        await app.state.access.create_user("dave", None, "builder", PASSWORD)

    async with client() as anon:
        st = (await anon.get("/api/v2/auth/status")).json()
        ok(st["sso"]["oidc"] and st["sso"]["password_login"] == "break_glass",
           "the login page offers SSO; passwords are for break-glass accounts only")

    async with client() as bob:
        r, _ = await sso_login(bob, sub="bob-1", email="bob@corp.example", groups=["agentos-builders"])
        me = (await bob.get("/api/v2/auth/me")).json()
        ok(r.status_code == 200 and me["username"] and me["role"] == "builder",
           "Bob signs in through the provider; account created on first sign-in with the builder role")
    async with client() as carol:
        await sso_login(carol, sub="carol-1", email="carol@corp.example", groups=["agentos-admins"])
        ok((await carol.get("/api/v2/auth/me")).json()["role"] == "admin", "Carol (admins group) is an admin")

    async with client() as kc:
        r = await kc.post("/api/v2/auth/login", json={"username": "keeper", "password": PASSWORD}, headers=UI)
        ok(r.status_code == 200 and r.json()["mfa_required"] and r.json()["enrol"],
           "break-glass admin: the password alone is not enough, MFA enrolment comes first")
        tok = r.json()["mfa_token"]
        ok((await kc.get("/api/v2/auth/me", headers={"Authorization": f"Bearer {tok}"})).status_code == 401,
           "attack: the pending MFA token is not a session or an API token")
        s = await kc.post("/api/v2/auth/mfa/enrol/start", json={"mfa_token": tok}, headers=UI)
        secret = s.json()["secret"]
        code = pyotp.TOTP(secret).now()
        f = await kc.post("/api/v2/auth/mfa/enrol/confirm", json={"mfa_token": tok, "code": code}, headers=UI)
        ok(f.status_code == 200 and len(f.json()["recovery_codes"]) >= 8,
           "TOTP enrolled at login; recovery codes shown once (stored hashed)")
        ok(any(e["details"].get("username") == "keeper" for e in await audit("auth.break_glass_login")),
           "the break-glass login is in the audit log")
    async with client() as kc2:
        r = await kc2.post("/api/v2/auth/login", json={"username": "keeper", "password": PASSWORD}, headers=UI)
        v = await kc2.post("/api/v2/auth/mfa/verify", json={"mfa_token": r.json()["mfa_token"], "code": code},
                           headers=UI)
        ok(v.status_code == 401 and (await kc2.get("/api/v2/auth/me")).status_code == 401,
           "attack: the same TOTP code used a second time is refused (replay)")

    print("[attack] forged tokens, login CSRF, replayed callback, password login while SSO is on")
    async with client() as dc:
        r = await dc.post("/api/v2/auth/login", json={"username": "dave", "password": PASSWORD}, headers=UI)
        ok(r.status_code == 401, "dave (not break-glass) cannot use a password while SSO is on (generic 401)")
    async with client() as eve:
        r1, (code, state) = await sso_login(eve, sub="bob-1", email="bob@corp.example", groups=["agentos-builders"])
        r2 = await eve.get("/api/v2/auth/sso/oidc/callback", params={"code": code, "state": state})
        ok(sso_error(r2) == "sso_failed", "attack: a replayed callback (code + state) is refused, state is single-use")
    async with client() as attacker, client() as victim:
        r = await attacker.get("/api/v2/auth/sso/oidc/start")
        code, state, _ = idp.authorize(r.headers["location"], sub="eve-1", email="eve@corp.example",
                                       groups=["agentos-admins"])
        await victim.get("/api/v2/auth/sso/oidc/start")
        r = await victim.get("/api/v2/auth/sso/oidc/callback", params={"code": code, "state": state})
        ok(sso_error(r) == "sso_failed" and (await victim.get("/api/v2/auth/me")).status_code == 401,
           "attack: login CSRF (attacker's code in the victim's browser) is refused")
    idp.sign_with = RSAKey.generate_key(2048, parameters={"kid": "k1"}, private=True)
    async with client() as mallory:
        r, _ = await sso_login(mallory, sub="carol-1", email="carol@corp.example", groups=["agentos-admins"])
        ok(sso_error(r) == "sso_failed" and (await mallory.get("/api/v2/auth/me")).status_code == 401,
           "attack: an ID token signed by an attacker's key (same kid) is refused")
    ok(any(e["outcome"] == "failed" and e["details"].get("reason") == "bad_signature"
           for e in await audit("auth.sso_login")), "the forged token is in the audit log")
    print("USE CASE 30: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
