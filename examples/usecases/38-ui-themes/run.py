"""Use case 38: UI themes, saved per user (MOCK only, isolated temp home).

Benign: a user picks Red Ops and gets it back; another user still sees Classic.
Attack inputs: setting another user's theme, an unknown theme id (with CSS in it), an oversized payload, a request
without the CSRF header, an anonymous request and the legacy token. All refused, and nothing changes.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AGENTOS_MOCK_LLM", "1")
os.environ["AGENTOS_FORBID_REAL_HOME"] = "1"
os.environ.setdefault("CREWAI_TELEMETRY_OPT_OUT", "1")

TOKEN = "uc38-synthetic-local-token"
# Throwaway accounts in a temp home: a fresh random password per run, so no credential is stored in the repo.
PASSWORD = "Uc38-" + secrets.token_urlsafe(18) + "-9a"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}
URL = "/api/v2/me/preferences"


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


async def _run_usecase_async() -> bool:
    with tempfile.TemporaryDirectory(prefix="agentos-uc38-", ignore_cleanup_errors=True) as td:
        proj, home = Path(td) / "project", Path(td) / "home"
        proj.mkdir()
        home.mkdir()
        (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        env = {
            "AGENTOS_INTERNAL_DOMAINS": "", "AGENTOS_MONGO_URI": "", "AGENTOS_API_TOKEN": TOKEN,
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
    from httpx import ASGITransport, AsyncClient

    from agentos_server.app import create_app

    app = create_app(project_path=str(proj))

    def client(**headers) -> AsyncClient:
        return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False),
                           base_url="http://localhost", headers={"Host": "localhost", **headers})

    async def session(username: str, role: str) -> AsyncClient:
        await app.state.access.create_user(username, None, role, PASSWORD)
        c = client()
        from tests.unit.agentos.sso.mfa_login import finish_login  # 6.4: admins pass the MFA step
        r = await c.post("/api/v2/auth/login", json={"username": username, "password": PASSWORD}, headers=UI)
        r = await finish_login(c, r, username, UI)
        ok(r.status_code == 200, f"{username} ({role}) signs in")
        c.headers.update({**UI, "X-AgentOS-CSRF": r.json()["me"]["csrf_token"]})
        return c

    async with app.router.lifespan_context(app):
        alice = await session("alice", "builder")
        viewer = await session("val", "viewer")
        anon = client(**UI)
        try:
            print("  benign")
            v = (await alice.get(URL)).json()
            ok((v["theme"], v["effects"]) == ("classic", "full"), "a new user starts with the Classic theme")
            v = (await alice.put(URL, json={"theme": "redops", "effects": "subtle"})).json()
            ok(v["theme"] == "redops", "alice picks Red Ops with subtle effects")
            v = (await alice.get(URL)).json()
            ok((v["theme"], v["effects"]) == ("redops", "subtle"), "she gets it back on her next visit")
            ok((await viewer.get(URL)).json()["theme"] == "classic", "another user still sees Classic")

            print("  attack inputs")
            alice_id = (await app.state.access.find_user("alice"))["id"]
            r = await viewer.put(URL, json={"theme": "classic", "user_id": alice_id})
            ok(r.status_code == 422, "a body that names another user is refused")
            await viewer.put(f"{URL}?user_id={alice_id}", json={"theme": "classic"})
            ok((await alice.get(URL)).json()["theme"] == "redops",
               "alice's theme did not change (the user id comes from the session, never the request)")
            r = await alice.put(URL, json={"theme": "matrix\"] body { display: none } [x=\""})
            ok(r.status_code == 422 and "display" not in r.text, "an unknown theme id is refused and not echoed back")
            r = await alice.put(URL, json={"theme": "classic", "padding": "a" * 100_000})
            ok(r.status_code == 413, "an oversized payload is refused")
            ok((await alice.get(URL)).json()["theme"] == "redops", "none of the refused requests changed anything")
            no_csrf = client(Cookie="; ".join(f"{k}={v}" for k, v in alice.cookies.items()), **UI)
            ok((await no_csrf.put(URL, json={"theme": "classic"})).status_code == 403,
               "a browser request without the CSRF header is refused")
            await no_csrf.aclose()
            ok((await anon.get(URL)).status_code == 401, "an anonymous request is refused")
            legacy = client(Authorization=f"Bearer {TOKEN}")
            ok((await legacy.put(URL, json={"theme": "redops"})).status_code == 400,
               "the legacy local token has no user, so it cannot save a theme")
            await legacy.aclose()
        finally:
            for c in (alice, viewer, anon):
                await c.aclose()
    print("USE CASE 38: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
