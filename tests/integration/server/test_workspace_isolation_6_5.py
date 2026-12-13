"""6.5 Part B isolation suite (MOCK, File storage, temp home).

Two workspaces, ``acme`` and ``globex``. globex's own admin plants a canary in every resource type it can create
through the API (flow, published version, run + events, webhook, schedule, vault secret, notification channel,
knowledge base + document, agent, MCP server, budget). Then:

- every HTTP route of the app (generated from the route table, every method, path parameters filled with globex's
  real ids) is called by acme's admin PAT, by acme's admin browser session, and by the instance admin of "default"
  (who is not a globex member): no response ever contains the canary, and globex's resources are intact after;
- the session switch, PAT binding, membership removal, archiving, the Slack inbound route, the webhook router, the
  worker / queue and per-workspace backup + restore are checked one by one.
"""

from __future__ import annotations

import re

import pytest
from httpx import ASGITransport, AsyncClient

from agentos.security.access import passwords as pw
from tests.unit.agentos.test_restructure_1_1b import _route_table, _v2_route_table
from agentos.security.workspaces.context import bind_workspace
from agentos_server.permissions_table import PERMISSIONS

LEGACY = "isolation-test-legacy-token"
PASSWORD = "violet-harbor-lantern-42"
CANARY = "CANARYglobex9d41c2"  # letters + digits only: valid in names, never produced by acme or the app itself
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}
A, B = "acme", "globex"

FLOW = {
    "id": "gflow", "name": f"flow {CANARY}", "entrypoint": "trig",
    "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
              "send": {"id": "send", "type": "send_email", "config": {},
                       "pinned_args": {"to": "support@corp.local", "subject": CANARY, "body": CANARY}}},
    # 6.5 Part A: a non-default workspace trusts no email domain until its admin configures one, so the trigger's
    # untrusted payload is not mapped into the external send (the run's inputs still carry the canary)
    "edges": [{"source": "trig", "target": "send", "arg_mapping": {}}],
}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.setenv("AGENTOS_INTERNAL_DOMAINS", "corp.local")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_V1_NO_AUTH", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return tmp_path


def client(app, **headers) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", **headers})


def bearer(app, token: str) -> AsyncClient:
    return client(app, Authorization=f"Bearer {token}")


async def login(c: AsyncClient, username: str) -> dict:
    from tests.unit.agentos.sso.mfa_login import finish_login

    r = await c.post("/api/v2/auth/login", json={"username": username, "password": PASSWORD}, headers=UI)
    r = await finish_login(c, r, username, UI)
    assert r.status_code == 200, r.text
    return r.json()["me"]


async def member_only_of(app, username: str, ws: str, role: str) -> str:
    """A user who is a member of ``ws`` only (not of "default"); returns the user id."""
    svc = app.state.access
    u = await svc.create_user(username, None, "viewer", PASSWORD)
    assert await svc.remove_member("default", u["id"])
    await svc.set_member(ws, u["id"], role, by="test")
    return u["id"]


async def build(project):
    """App + root (instance admin, super-admin) + acme admin alice + globex admin bob + planted globex canaries."""
    from agentos_server.app import create_app

    app = create_app(str(project))
    svc = app.state.access
    root = await svc.create_user("root", None, "admin", PASSWORD)
    await svc.ensure_super_admin()
    reg = app.state.workspaces.registry
    await reg.create(A, "Acme", created_by="test")
    await reg.create(B, "Globex", created_by="test")
    alice = await member_only_of(app, "alice", A, "admin")
    bob = await member_only_of(app, "bob", B, "admin")
    tok = {
        "root": (await svc.create_token(root["id"], "root-pat", 30))[0],
        "alice": (await svc.create_token(alice, "alice-pat", 30, workspace_id=A))[0],
        "bob": (await svc.create_token(bob, "bob-pat", 30, workspace_id=B))[0],
    }
    ids = await plant(app, tok["bob"])
    return app, tok, ids


async def plant(app, bob_token: str) -> dict:
    """globex's admin creates one canary-bearing resource of every type the API offers."""
    ids: dict = {"flow_id": "gflow"}
    async with bearer(app, bob_token) as b:
        assert (await b.post("/api/v2/flows", json=FLOW)).status_code == 201
        r = await b.post("/api/v2/flows/gflow/publish", json={"note": CANARY})
        assert r.status_code == 200, r.text
        r = await b.post("/api/v2/flows/gflow/runs", json={"inputs": {"payload": CANARY}})
        assert r.status_code in (200, 201, 202), r.text
        ids["run_id"] = r.json()["run_id"]
        r = await b.post("/api/v2/webhooks", json={"name": f"hook{CANARY}", "flow_id": "gflow"})
        assert r.status_code in (200, 201), r.text
        ids["webhook_id"] = r.json()["webhook_id"]
        r = await b.post("/api/v2/schedules", json={"name": f"sched{CANARY}", "flow_id": "gflow",
                                                    "cron_expression": "0 9 * * *", "inputs": {"text": CANARY}})
        assert r.status_code in (200, 201), r.text
        ids["schedule_id"] = r.json()["schedule_id"]
        assert (await b.post("/api/v2/vault/keys", json={"name": "GLOBEX_KEY", "secret": CANARY})).status_code == 200
        r = await b.post("/api/v2/notify/channels", json={
            "type": "email", "name": "globexmail", "host": "127.0.0.1", "port": 2525, "security": "none",
            "allow_insecure_local": True, "from_address": f"{CANARY.lower()}@corp.local"})
        assert r.status_code == 201, r.text
        r = await b.post("/api/v2/knowledge", json={"name": f"kb{CANARY}", "description": CANARY})
        assert r.status_code == 201, r.text
        ids["kb_id"] = r.json()["id"]
        r = await b.post(f"/api/v2/knowledge/{ids['kb_id']}/documents", params={"filename": "g.txt"},
                         content=f"the globex secret word is {CANARY}".encode(),
                         headers={"Content-Type": "application/octet-stream"})
        assert r.status_code in (200, 201), r.text
        ids["doc_id"] = r.json().get("id") or r.json().get("doc_id")
        r = await b.post("/api/v2/agents", json={"name": "GlobexAgent", "role": "r", "goal": CANARY,
                                                 "backstory": CANARY, "tools": [], "llm_tags": ["fast"]})
        assert r.status_code == 200, r.text
        r = await b.post("/api/v2/mcp-servers", json={"name": "globexmcp", "transport": "stdio", "command": "python",
                                                      "args": ["server.py"], "env": {"MODE": CANARY},
                                                      "secret_env": {}})
        assert r.status_code == 200, r.text
        assert (await b.put("/api/v2/budgets", json={"budgets": {"global_daily": 7}})).status_code == 200
    # the run's worker step (the job carries globex; the worker binds it)
    from agentos.engine.flows.worker import FlowWorker

    s = app.state
    w = FlowWorker(queue=s.queue, storage=s.storage, policy=s.security_policy, transport_registry=s.transport_registry,
                   staging_registry=s.staging_registry)
    with bind_workspace(B):
        while await w.run_once():
            pass
    return ids


def concrete(path: str, ids: dict) -> str:
    """Path parameters filled with globex's real ids (anything else: the parameter name itself)."""
    fill = {"flow_id": ids["flow_id"], "run_id": ids["run_id"], "webhook_id": ids["webhook_id"],
            "schedule_id": ids["schedule_id"], "kb_id": ids["kb_id"], "doc_id": ids.get("doc_id") or "x",
            "name": "globexmcp", "version": "1", "secret_path": "x", "provider_name": "groq",
            "workspace_id": B, "user_id": "x", "node_id": "send"}
    return re.sub(r"\{([^}]+)\}", lambda m: str(fill.get(m.group(1).split(":")[0], m.group(1))), path)


async def sweep(app, c: AsyncClient, ids: dict, headers: dict | None = None) -> list:
    """Every HTTP route, every method; returns [(method, path, status)] whose response shows the canary."""
    leaks = []
    for p, m in _route_table(app) + _v2_route_table(app):
        if m == "WS" or (m, p) not in PERMISSIONS:
            continue
        r = await c.request(m, concrete(p, ids), json={}, headers=headers or {})
        if CANARY in r.text or CANARY.lower() in r.text:
            leaks.append((m, p, r.status_code))
    return leaks


async def globex_intact(app, bob_token: str, ids: dict) -> None:
    async with bearer(app, bob_token) as b:
        assert CANARY in (await b.get("/api/v2/flows/gflow")).text
        assert CANARY in (await b.get(f"/api/v2/webhooks/{ids['webhook_id']}")).text
        assert CANARY in (await b.get(f"/api/v2/knowledge/{ids['kb_id']}")).text
        assert "GLOBEX_KEY" in (await b.get("/api/v2/vault/keys")).text
        assert "globexmcp" in (await b.get("/api/v2/mcp-servers")).text
    with bind_workspace(B):
        assert await app.state.storage.runs.get(ids["run_id"]) is not None
        assert await app.state.vault.reveal("GLOBEX_KEY") == CANARY


# ------------------------------------------------------------------ the generated route sweep


@pytest.mark.asyncio
async def test_no_route_leaks_or_changes_another_workspace(project):
    app, tok, ids = await build(project)
    async with bearer(app, tok["bob"]) as b:  # sanity: globex's admin sees its canaries (else the sweep proves nothing)
        assert CANARY in (await b.get("/api/v2/flows/gflow")).text
    for who in ("alice", "root"):  # acme's admin (PAT bound to acme); the instance admin of "default"
        async with bearer(app, tok[who]) as c:
            assert await sweep(app, c, ids) == [], who
    async with client(app) as c:  # acme's admin through a browser session (CSRF on state-changing calls)
        me = await login(c, "alice")
        assert me["workspace_id"] == A
        csrf = {**UI, "X-AgentOS-CSRF": me.get("csrf_token") or ""}
        assert await sweep(app, c, ids, headers=csrf) == []
    await globex_intact(app, tok["bob"], ids)
    for ws in (A, "default"):  # nothing of globex's landed in acme's or default's stores
        with bind_workspace(ws):
            assert await app.state.storage.flows.get_draft("gflow") is None
            assert await app.state.storage.runs.get(ids["run_id"]) is None
            assert CANARY not in await app.state.audit.export_jsonl()
            with pytest.raises(Exception):
                await app.state.vault.reveal("GLOBEX_KEY")


# ------------------------------------------------------------------ membership, session, PAT, archive


@pytest.mark.asyncio
async def test_session_switch_is_explicit_audited_and_membership_bound(project):
    app, tok, ids = await build(project)
    svc = app.state.access
    carol = await member_only_of(app, "carol", A, "viewer")
    await svc.set_member(B, carol, "admin", by="test")
    async with client(app) as c:
        me = await login(c, "carol")
        csrf = {**UI, "X-AgentOS-CSRF": me.get("csrf_token") or ""}
        listed = (await c.get("/api/v2/workspaces")).json()
        assert {w["id"]: w["role"] for w in listed["workspaces"]} == {A: "viewer", B: "admin"}
        other = B if listed["current"] == A else A
        r = await c.post("/api/v2/auth/workspace", json={"workspace_id": other}, headers=csrf)
        assert r.status_code == 200, r.text
        assert (await c.get("/api/v2/auth/me")).json()["workspace_id"] == other
        for ws in ("default", "nope", "BAD id"):  # not a member / unknown / invalid: one answer
            r = await c.post("/api/v2/auth/workspace", json={"workspace_id": ws}, headers=csrf)
            assert r.status_code == 404 and r.json()["detail"] == "Workspace not found", ws
    acts = [e["action"] for e in (await app.state.system_audit.query(limit=50))["entries"]]
    assert "workspace.switch" in acts
    assert (await app.state.system_audit.verify())["status"] == "ok"


@pytest.mark.asyncio
async def test_pat_is_bound_to_one_workspace_and_dies_with_its_membership(project):
    app, tok, ids = await build(project)
    svc = app.state.access
    async with bearer(app, tok["bob"]) as b:
        me = (await b.get("/api/v2/auth/me")).json()
        assert me["workspace_id"] == B and "instance_admin" not in me["capabilities"]
        for path in ("/api/v2/users", "/api/v2/sso/config", "/api/v2/access/legacy-token"):
            assert (await b.get(path)).status_code == 403, path  # a workspace admin is not an instance admin
        assert (await b.post("/api/v2/auth/workspace", json={"workspace_id": A})).status_code in (400, 403)
    bob = (await svc.find_user("bob"))["id"]
    await svc.set_member(B, (await svc.find_user("root"))["id"], "admin", by="test")  # keep an admin in globex
    await svc.remove_member(B, bob)
    async with bearer(app, tok["bob"]) as b:
        assert (await b.get("/api/v2/flows")).status_code == 401
    async with bearer(app, tok["alice"]) as a:
        assert (await a.get("/api/v2/flows")).status_code == 200
    await app.state.workspaces.registry.set_status(A, "archived")  # archived: its tokens stop authenticating
    async with bearer(app, tok["alice"]) as a:
        assert (await a.get("/api/v2/flows")).status_code == 401


@pytest.mark.asyncio
async def test_member_management_is_by_exact_name_and_stays_in_the_workspace(project):
    app, tok, ids = await build(project)
    async with bearer(app, tok["alice"]) as a:
        members = (await a.get("/api/v2/workspace/members")).json()["members"]
        assert [m["username"] for m in members] == ["alice"]  # never globex's or default's users
        assert (await a.put("/api/v2/workspace/members", json={"user": "bo", "role": "viewer"})).status_code == 404
        r = await a.put("/api/v2/workspace/members", json={"user": "bob", "role": "viewer"})
        assert r.status_code == 200 and r.json()["workspace_id"] == A
        alice = (await app.state.access.find_user("alice"))["id"]
        assert (await a.put("/api/v2/workspace/members", json={"user": "alice", "role": "viewer"})).status_code == 409
        assert (await a.delete(f"/api/v2/workspace/members/{alice}")).status_code == 409
    bob = await app.state.access.find_user("bob")
    assert await app.state.access.role_in(bob, B) == "admin" and await app.state.access.role_in(bob, A) == "viewer"


@pytest.mark.asyncio
async def test_super_admin_is_session_only_audited_and_grants_no_data(project):
    app, tok, ids = await build(project)
    async with bearer(app, tok["root"]) as r:  # a PAT never carries super-admin
        assert (await r.get("/api/v2/super/workspaces")).status_code == 403
    async with client(app) as c:
        me = await login(c, "root")
        assert me["super_admin"] is True
        csrf = {**UI, "X-AgentOS-CSRF": me.get("csrf_token") or ""}
        ws = (await c.get("/api/v2/super/workspaces")).json()["workspaces"]
        assert {w["id"] for w in ws} >= {"default", A, B}
        r = await c.post("/api/v2/super/workspaces", json={"id": "initech", "name": "Initech", "admin": "alice"},
                         headers=csrf)
        assert r.status_code == 201, r.text
        assert (await c.post("/api/v2/super/workspaces", json={"id": "initech"}, headers=csrf)).status_code == 409
        assert (await c.put("/api/v2/super/workspaces/default/status", json={"status": "archived"},
                            headers=csrf)).status_code == 409
        # super-admin is not a globex member: switching there is refused, its data stays out of reach
        assert (await c.post("/api/v2/auth/workspace", json={"workspace_id": B}, headers=csrf)).status_code == 404
        audit = (await c.get("/api/v2/super/audit")).json()
        assert audit["verify"]["status"] == "ok"
        assert "workspace.create" in [e["action"] for e in audit["entries"]]
        assert CANARY not in str(audit)
    alice = await app.state.access.find_user("alice")
    assert await app.state.access.role_in(alice, "initech") == "admin"


# ------------------------------------------------------------------ inbound: Slack, webhooks, worker


@pytest.mark.asyncio
async def test_inbound_routes_bind_only_their_own_workspace(project):
    app, tok, ids = await build(project)
    async with client(app) as anon:
        for ws in (B, "nope", "BAD"):  # per-workspace Slack route: unconfigured, unknown, invalid: the same 404
            r = await anon.post(f"/api/v2/integrations/slack/interactions/{ws}", content=b"payload=%7B%7D",
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
            assert r.status_code == 404 and CANARY not in r.text, ws
    from agentos_server.routes_hooks import _webhook_workspace

    class _Req:
        def __init__(self, app):
            self.app = app

    assert await _webhook_workspace(_Req(app), "not-a-real-secret-path") == "default"
    with bind_workspace(B):  # the run exists only in globex (the worker ran it bound to globex)
        assert await app.state.storage.runs.get(ids["run_id"]) is not None
    with bind_workspace(A):
        assert await app.state.storage.runs.get(ids["run_id"]) is None


# ------------------------------------------------------------------ backup / restore


@pytest.mark.asyncio
async def test_backup_is_per_workspace_and_restore_cannot_cross(project, tmp_path):
    import tarfile

    from agentos.storage.backup import BackupIntegrityError, create_backup, restore_backup

    app, tok, ids = await build(project)
    out = tmp_path / "globex.tar.gz"
    st = app.state.workspaces.storage(B)  # the concrete globex Storage (app.state.storage is a per-call proxy)
    res = await create_backup(storage=st, out_path=str(out))
    assert res.file_count > 0
    with tarfile.open(out) as t:
        names = t.getnames()
        manifest = t.extractfile("manifest.json").read().decode()
    assert '"workspace_id": "globex"' in manifest
    assert not any("system_audit" in n or "workspace_members" in n or "access_users" in n for n in names)
    for wrong in ("default", A):
        with pytest.raises(BackupIntegrityError, match="cannot be restored into workspace"):
            await restore_backup(archive_path=str(out), project_path=str(project), workspace_id=wrong, force=True)
    out_d = tmp_path / "default.tar.gz"  # default's backup never carries globex's data
    st_d = app.state.workspaces.storage("default")
    await create_backup(storage=st_d, out_path=str(out_d))
    with tarfile.open(out_d) as t:
        for m in t.getmembers():
            f = t.extractfile(m)
            if f is not None:
                assert CANARY.encode() not in f.read(), m.name
