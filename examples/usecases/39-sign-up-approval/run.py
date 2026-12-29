"""Use case 39: sign in as admin with a password, and let people request an account that an admin approves (MOCK only,
isolated temp home).

Benign: the admin signs in with username + password only (no authenticator app), turns sign-up on, a person requests
an account, the admin approves it as a builder, and that person signs in with exactly that role.
Attack inputs: a sign-up while sign-up is off, a sign-up that tries to pick its own role or email, a pending account
trying to sign in or call the API, a non-admin trying to approve themselves, enabling a request with the edit route
instead of approving it, and a burst of sign-ups from one address. All refused, and nothing gains access.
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

TOKEN = "uc39-synthetic-local-token"
# Throwaway accounts in a temp home: fresh random passwords per run, so no credential is stored in the repo.
ADMIN_PASSWORD = "Uc39a-" + secrets.token_urlsafe(18) + "-9a"
NEW_PASSWORD = "Uc39n-" + secrets.token_urlsafe(18) + "-7q"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


async def _run_usecase_async() -> bool:
    with tempfile.TemporaryDirectory(prefix="agentos-uc39-", ignore_cleanup_errors=True) as td:
        proj, home = Path(td) / "project", Path(td) / "home"
        proj.mkdir()
        home.mkdir()
        (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        env = {
            "AGENTOS_INTERNAL_DOMAINS": "", "AGENTOS_MONGO_URI": "", "AGENTOS_API_TOKEN": TOKEN,
            "AGENTOS_VAULT_PATH": str(home / "vault.json"), "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"),
            "AGENTOS_API_TOKEN_FILE": str(home / "api.token"), "AGENTOS_DATA_DIR": str(home / "data"),
            "AGENTOS_OFFLINE": "", "AGENTOS_PUBLIC_URL": "", "AGENTOS_REQUIRE_ADMIN_MFA": "",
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

    async def sign_in(c: AsyncClient, username: str, password: str):
        return await c.post("/api/v2/auth/login", json={"username": username, "password": password}, headers=UI)

    async def signup(c: AsyncClient, body: dict):
        return await c.post("/api/v2/auth/signup", json=body, headers=UI)

    async with app.router.lifespan_context(app):
        await app.state.access.create_user("owner", None, "admin", ADMIN_PASSWORD)
        admin, applicant, other = client(), client(), client()
        try:
            print("  benign")
            r = await sign_in(admin, "owner", ADMIN_PASSWORD)
            ok(r.status_code == 200 and "mfa_required" not in r.json(),
               "the admin signs in with username + password only (no authenticator app)")
            admin.headers.update({**UI, "X-AgentOS-CSRF": r.json()["me"]["csrf_token"]})

            print("  attack inputs (sign-up off)")
            r = await signup(applicant, {"username": "early-bird", "password": NEW_PASSWORD})
            ok(r.status_code == 403, "a sign-up while sign-up is off is refused")
            ok(await app.state.access.find_user("early-bird") is None, "and no account was created")

            print("  benign")
            r = await admin.put("/api/v2/access/policy", json={"allow_signup": True})
            ok(r.status_code == 200 and r.json()["allow_signup"], "the admin turns sign-up on")
            r = await signup(applicant, {"username": "priya", "display_name": "Priya S", "password": NEW_PASSWORD})
            ok(r.status_code == 201 and r.json()["status"] == "pending", "a person requests an account")

            print("  attack inputs (pending account)")
            r = await signup(other, {"username": "mallory", "password": NEW_PASSWORD, "role": "admin"})
            ok(r.status_code == 422, "a sign-up that picks its own role is refused")
            r = await signup(other, {"username": "mallory", "password": NEW_PASSWORD, "email": "approvals@evil.example"})
            ok(r.status_code == 422, "a sign-up that sets its own email (where approval links go) is refused")
            r = await sign_in(applicant, "priya", NEW_PASSWORD)
            ok(r.status_code == 403 and "waiting for an admin" in r.json()["detail"],
               "the pending account cannot sign in")
            ok((await applicant.get("/api/v2/flows")).status_code == 401, "and cannot call the API")
            uid = (await app.state.access.find_user("priya"))["id"]
            await app.state.access.create_user("bob", None, "builder", NEW_PASSWORD)
            r = await sign_in(other, "bob", NEW_PASSWORD)
            other.headers.update({**UI, "X-AgentOS-CSRF": r.json()["me"]["csrf_token"]})
            r = await other.post(f"/api/v2/users/{uid}/approve", json={"role": "admin"})
            ok(r.status_code == 403, "a non-admin cannot approve a request (or give it admin)")
            r = await admin.put(f"/api/v2/users/{uid}", json={"disabled": False})
            ok(r.status_code == 409, "a request cannot be switched on with the edit route; it must be approved")
            ok((await app.state.access.find_user("priya"))["pending"], "the request is still pending")

            print("  benign")
            r = await admin.post(f"/api/v2/users/{uid}/approve", json={"role": "builder"})
            ok(r.status_code == 200 and r.json()["role"] == "builder", "the admin approves priya as a builder")
            r = await sign_in(applicant, "priya", NEW_PASSWORD)
            ok(r.status_code == 200 and r.json()["me"]["role"] == "builder", "priya signs in with exactly that role")
            ok((await applicant.get("/api/v2/flows")).status_code == 200, "and can use the builder pages")
            r = await signup(other, {"username": "spammy0", "password": NEW_PASSWORD})
            rid = (await app.state.access.find_user("spammy0"))["id"]
            r = await admin.post(f"/api/v2/users/{rid}/reject")
            ok(r.status_code == 200 and await app.state.access.find_user("spammy0") is None,
               "a rejected request is deleted")

            print("  attack inputs (flood)")
            codes = [(await signup(other, {"username": f"spammy{i}", "password": NEW_PASSWORD})).status_code
                     for i in range(1, 6)]
            ok(429 in codes, "a burst of sign-ups from one address is rate limited")
            acts = {e["action"] for e in await app.state.audit.for_workspace("default").entries()}
            ok({"user.signup", "user.approve", "user.reject", "access_policy.update"} <= acts,
               "sign-up, approval, rejection and the policy change are in the audit log")
        finally:
            for c in (admin, applicant, other):
                await c.aclose()
    print("USE CASE 39: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
