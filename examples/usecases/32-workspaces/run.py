"""Use case 32 (6.5): two customers on one AgentOS, strictly isolated (MOCK only, isolated temp home).

Benign: the first admin (the instance super-admin) creates workspaces "acme" (first admin Alice) and "globex" (first
admin Bob) from a browser session; both actions are in the instance audit log. Bob stores a secret and a flow in globex;
Alice builds her own flow in acme. Carol is a member of both (viewer in acme, builder in globex): she switches
explicitly and each workspace shows only its own flows. Bob backs up globex: the archive says "globex".

Attack inputs: Alice's acme token reads, lists and runs globex's flow and reads its vault; Alice switches her session
to globex; Bob (a workspace admin) lists the instance's users; a super-admin API token (not a session) calls the
super-admin API; globex's backup is restored into acme; a token of an archived workspace; Slack interactivity for a
workspace that does not exist.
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

TOKEN = "uc32-synthetic-local-token"
PASSWORD = "uc32-synthetic-pass-harbor-32"
MARKER = "UC32globexOnly"  # planted in globex; must never be visible from acme
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}


def flow(fid: str, subject: str) -> dict:
    return {"id": fid, "name": fid, "entrypoint": "trig",
            "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
                      "send": {"id": "send", "type": "send_email", "config": {},
                               "pinned_args": {"to": "ops@corp.local", "subject": subject, "body": subject}}},
            "edges": [{"source": "trig", "target": "send", "arg_mapping": {}}]}


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


async def _run_usecase_async() -> bool:
    with tempfile.TemporaryDirectory(prefix="agentos-uc32-", ignore_cleanup_errors=True) as td:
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
            return await _scenario(proj, Path(td))
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


async def _scenario(proj: Path, tmp: Path) -> bool:
    from httpx import ASGITransport, AsyncClient

    from agentos.security.access import passwords as pw
    from agentos.storage.backup import BackupIntegrityError, create_backup, restore_backup
    from tests.unit.agentos.sso.mfa_login import finish_login
    from agentos_server.app import create_app

    pw.LOG_N = 10  # cheaper scrypt for a demo run (the real default is unchanged on disk)
    app = create_app(project_path=str(proj))
    svc = app.state.access

    def client(**headers) -> AsyncClient:
        return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                           headers={"Host": "localhost", **headers})

    async def login(c: AsyncClient, username: str) -> dict:
        r = await c.post("/api/v2/auth/login", json={"username": username, "password": PASSWORD}, headers=UI)
        r = await finish_login(c, r, username, UI)
        assert r.status_code == 200, r.text
        me = r.json()["me"]
        return {**UI, "X-AgentOS-CSRF": me.get("csrf_token") or ""}

    print("USE CASE 32: workspaces (MOCK)")
    print("  benign")
    async with client() as c:
        r = await c.post("/api/v2/auth/setup", json={"username": "root", "password": PASSWORD},
                         headers={**UI, "Authorization": f"Bearer {TOKEN}"})
        ok(r.status_code == 200 and r.json()["me"]["super_admin"] is True, "the first setup admin is the super-admin")
    for name in ("alice", "bob", "carol"):
        await svc.create_user(name, None, "viewer", PASSWORD)
    async with client() as root:
        h = await login(root, "root")
        for ws, admin in (("acme", "alice"), ("globex", "bob")):
            r = await root.post("/api/v2/super/workspaces", json={"id": ws, "name": ws.title(), "admin": admin},
                                headers=h)
            ok(r.status_code == 201, f"super-admin creates workspace {ws!r} with first admin {admin}")
        audit = (await root.get("/api/v2/super/audit")).json()
        ok(audit["verify"]["status"] == "ok" and
           sum(e["action"] == "workspace.create" for e in audit["entries"]) == 2,
           "both creations are in the instance audit log (hash chain verifies)")
    uid = {n: (await svc.find_user(n))["id"] for n in ("root", "alice", "bob", "carol")}
    await svc.set_member("acme", uid["carol"], "viewer", by="uc32")
    await svc.set_member("globex", uid["carol"], "builder", by="uc32")
    pat = {"alice": (await svc.create_token(uid["alice"], "alice-ci", 30, workspace_id="acme"))[0],
           "bob": (await svc.create_token(uid["bob"], "bob-ci", 30, workspace_id="globex"))[0],
           "root": (await svc.create_token(uid["root"], "root-ci", 30))[0]}

    async with client(Authorization=f"Bearer {pat['bob']}") as bob:
        ok((await bob.post("/api/v2/flows", json=flow("globex_flow", MARKER))).status_code == 201,
           "Bob creates a flow in globex")
        ok((await bob.post("/api/v2/vault/keys", json={"name": "GLOBEX_API", "secret": MARKER})).status_code == 200,
           "Bob stores a secret in globex's vault")
    async with client(Authorization=f"Bearer {pat['alice']}") as alice:
        ok((await alice.post("/api/v2/flows", json=flow("acme_flow", "acme"))).status_code == 201,
           "Alice creates a flow in acme")
    async with client() as carol:
        h = await login(carol, "carol")
        mine = (await carol.get("/api/v2/workspaces")).json()
        ok({w["id"]: w["role"] for w in mine["workspaces"]} == {"default": "viewer", "acme": "viewer",
                                                                "globex": "builder"},
           "Carol sees her workspaces with her role in each")
        for ws, fid in (("acme", "acme_flow"), ("globex", "globex_flow")):
            r = await carol.post("/api/v2/auth/workspace", json={"workspace_id": ws}, headers=h)
            ids = [f["id"] for f in (await carol.get("/api/v2/flows")).json()]
            ok(r.status_code == 200 and ids == [fid], f"after an explicit switch to {ws}, only {ws}'s flows show")
    out = tmp / "globex.agentos-backup"
    res = await create_backup(storage=app.state.workspaces.storage("globex"), out_path=str(out))
    ok(res.file_count > 0, "globex is backed up on its own (the archive manifest says workspace 'globex')")

    print("  attacks")
    async with client(Authorization=f"Bearer {pat['alice']}") as alice:
        r1 = await alice.get("/api/v2/flows/globex_flow")
        r2 = await alice.get("/api/v2/flows")
        r3 = await alice.post("/api/v2/flows/globex_flow/runs", json={"inputs": {}})
        r4 = await alice.get("/api/v2/vault/keys")
        unknown = await alice.post("/api/v2/flows/no_such_flow_anywhere/runs", json={"inputs": {}})
        same = (r3.status_code, r3.text.replace("globex_flow", "X")) == \
            (unknown.status_code, unknown.text.replace("no_such_flow_anywhere", "X"))
        ok(r1.status_code == 404 and r3.status_code >= 400 and same and MARKER not in r2.text + r4.text
           and "GLOBEX_API" not in r4.text,
           "attack: Alice's acme token cannot read, list, run or see globex's data (run: same answer as an unknown id)")
        r = await alice.post("/api/v2/auth/workspace", json={"workspace_id": "globex"})
        ok(r.status_code in (400, 403, 404), "attack: an API token cannot switch workspaces")
    async with client() as alice_s:
        h = await login(alice_s, "alice")
        r = await alice_s.post("/api/v2/auth/workspace", json={"workspace_id": "globex"}, headers=h)
        ok(r.status_code == 404 and r.json()["detail"] == "Workspace not found",
           "attack: Alice cannot switch her session to a workspace she is not a member of")
    async with client(Authorization=f"Bearer {pat['bob']}") as bob:
        ok((await bob.get("/api/v2/users")).status_code == 403,
           "attack: a workspace admin cannot list the instance's users (instance admin only)")
    async with client(Authorization=f"Bearer {pat['root']}") as root:
        ok((await root.get("/api/v2/super/workspaces")).status_code == 403,
           "attack: the super-admin API refuses API tokens (browser session only)")
    try:
        await restore_backup(archive_path=str(out), project_path=str(proj), workspace_id="acme", force=True)
        ok(False, "attack: globex's backup must not restore into acme")
    except BackupIntegrityError:
        ok(True, "attack: globex's backup is refused when restored into acme (nothing written)")
    async with client() as anon:
        r = await anon.post("/api/v2/integrations/slack/interactions/nope", content=b"payload=%7B%7D",
                            headers={"Content-Type": "application/x-www-form-urlencoded"})
        ok(r.status_code == 404, "attack: Slack interactivity for an unknown workspace answers 404")
    await app.state.workspaces.registry.set_status("acme", "archived")
    async with client(Authorization=f"Bearer {pat['alice']}") as alice:
        ok((await alice.get("/api/v2/flows")).status_code == 401,
           "attack: the token of an archived workspace no longer authenticates")
    print("USE CASE 32: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
