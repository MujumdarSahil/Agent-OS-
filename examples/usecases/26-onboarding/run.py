"""Use case 26 (5.7b): first-run checklist, saved per user (MOCK only, isolated temp home).

Benign: a new user sees four open steps, ticks one, the tick is saved for that user only, hiding and showing works.
Attack inputs: a body that names another user, an unknown step, a request without the CSRF header, an anonymous
request, and a viewer who ticks "install a pack" and then tries to install one. The checklist is UI state only, so
it must never change who may do what.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AGENTOS_MOCK_LLM", "1")
os.environ["AGENTOS_FORBID_REAL_HOME"] = "1"
os.environ.setdefault("CREWAI_TELEMETRY_OPT_OUT", "1")

TOKEN = "uc26-synthetic-local-token"
PASSWORD = "uc26-synthetic-pass-lantern-77"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}
STEPS = ["connect_model", "demo_flow", "install_pack", "setup_approvals"]


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


async def _run_usecase_async() -> bool:
    with tempfile.TemporaryDirectory(prefix="agentos-uc26-", ignore_cleanup_errors=True) as td:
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
            v = (await alice.get("/api/v2/me/onboarding")).json()
            ok([s["id"] for s in v["steps"]] == STEPS and v["completed"] == 0 and v["persisted"],
               "a new user sees the four steps, none done, progress saved per user")
            v = (await alice.put("/api/v2/me/onboarding", json={"done": ["demo_flow"]})).json()
            ok(v["completed"] == 1, "alice ticks 'run the demo flow'")
            ok((await alice.get("/api/v2/me/onboarding")).json()["completed"] == 1, "the tick is still there on reload")
            ok((await viewer.get("/api/v2/me/onboarding")).json()["completed"] == 0, "another user's checklist is untouched")
            ok((await alice.put("/api/v2/me/onboarding", json={"dismissed": True})).json()["dismissed"] is True,
               "alice hides the checklist")
            ok((await alice.put("/api/v2/me/onboarding", json={"dismissed": False})).json()["completed"] == 1,
               "showing it again keeps her progress")

            print("  attack inputs")
            r = await viewer.put("/api/v2/me/onboarding", json={"done": ["connect_model"], "user_id": "alice"})
            ok(r.status_code == 200, "a body naming another user is accepted only as the caller's own update")
            ticked = [s["id"] for s in (await alice.get("/api/v2/me/onboarding")).json()["steps"] if s["ticked"]]
            ok(ticked == ["demo_flow"], "alice's record did not change (the user id comes from the session, never the body)")
            r = await alice.put("/api/v2/me/onboarding", json={"done": ["make_me_admin"]})
            ok(r.status_code == 400, "an unknown step is refused")
            no_csrf = client(Cookie="; ".join(f"{k}={v}" for k, v in alice.cookies.items()), **UI)
            ok((await no_csrf.put("/api/v2/me/onboarding", json={"dismissed": True})).status_code == 403,
               "a browser request without the CSRF header is refused")
            await no_csrf.aclose()
            ok((await anon.get("/api/v2/me/onboarding")).status_code == 401, "an anonymous request is refused")
            ok((await viewer.put("/api/v2/me/onboarding", json={"done": ["install_pack"]})).status_code == 200,
               "a viewer may tick 'install a pack' on their own checklist")
            r = await viewer.post("/api/v2/packs/official/phishing-triage/install")
            ok(r.status_code == 403, "but installing a pack is still refused for a viewer (the checklist grants nothing)")
        finally:
            for c in (alice, viewer, anon):
                await c.aclose()
    print("USE CASE 26: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
