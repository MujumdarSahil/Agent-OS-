"""5.1 OAuth API (MOCK: local fake provider on 127.0.0.1; no real provider is contacted).

- every OAuth route is in the permission table (deny by default); permissions per role on every route
- the full browser round trip over HTTP: start -> HttpOnly binding cookie -> provider -> callback -> UI redirect;
  a callback without the binding cookie (another browser) is refused; a redirect_uri on the callback is ignored
- publish with someone else's connection is refused; allowed for the owner
- the vault API hides and refuses reserved "oauth.*" entries
- CANARY: a canary access token, refresh token and client secret (and the refreshed pair) never appear in any API
  response or redirect, event, run record, log record, audit entry (whole chain), OTel span or backup archive
"""

from __future__ import annotations

import gzip
import json
import logging
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from httpx import ASGITransport, AsyncClient

from agentos.security.access import passwords as pw
from agentos.integrations.oauth.http import OAuthHttp
from tests.unit.agentos.oauth.fake_provider import CANARY_ACCESS, CANARY_CLIENT_SECRET, CANARY_REFRESH, FakeProvider
from agentos_server.app import create_app
from agentos_server.permissions_table import PERMISSIONS

PASSWORD = "violet-harbor-lantern-42"
OA = "/api/v2/oauth"
CANARIES = (CANARY_ACCESS, CANARY_REFRESH, CANARY_CLIENT_SECRET)
APP_BODY = {"id": "google", "provider": "google", "client_id": "google-client", "client_secret": CANARY_CLIENT_SECRET}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", "test-token")
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.setenv("AGENTOS_INTERNAL_DOMAINS", "corp.local")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_OFFLINE", raising=False)
    monkeypatch.delenv("AGENTOS_PUBLIC_URL", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def fake():
    f = FakeProvider().start()
    f.clients["google-client"] = CANARY_CLIENT_SECRET
    yield f
    f.stop()


def client(app, token: str) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", "Authorization": f"Bearer {token}"})


async def roles(app) -> dict:
    out = {}
    for r in ("viewer", "builder", "builder2", "admin"):
        role = "builder" if r.startswith("builder") else r
        svc = app.state.access
        if await svc.find_user(f"u_{r}") is None:
            await svc.create_user(f"u_{r}", None, role, PASSWORD)
        u = await svc.find_user(f"u_{r}")
        raw, _ = await svc.create_token(u["id"], f"u_{r}-pat", 30)
        out[r] = client(app, raw)
    return out


def make_app(project, fake):
    app = create_app(project_path=str(project))
    app.state.oauth.http = OAuthHttp(allowlist=["127.0.0.1"], rewrite=fake.rewrite)
    return app


async def connect_via_http(c: AsyncClient, fake: FakeProvider, *, purpose: str = "send+read", name: str = "Support",
                           extra_callback: dict | None = None):
    r = await c.post(f"{OA}/connections/start", json={"app_id": "google", "purpose": purpose, "name": name,
                                                     "confidentiality": "internal"})
    assert r.status_code == 200, r.text
    cookie = r.headers.get("set-cookie", "")
    assert "agentos_oauth_bind" in cookie and "httponly" in cookie.lower() and "samesite=lax" in cookie.lower()
    body = r.json()
    loc = fake.authorize(body["authorize_url"])
    q = {k: v[0] for k, v in parse_qs(urlsplit(loc).query).items()}
    cb = await c.get(f"{OA}/callback", params={**q, **(extra_callback or {})})
    return body["connection_id"], cb


def test_every_oauth_route_is_in_the_permission_table(project):
    from tests.unit.agentos.test_restructure_1_1b import _v2_route_table

    app = create_app(project_path=str(project))
    routes = {(m, p) for p, m in _v2_route_table(app) if p.startswith(OA)}
    assert len(routes) == 11
    assert all(k in PERMISSIONS for k in routes)
    assert PERMISSIONS[("GET", f"{OA}/callback")] == "public"
    assert PERMISSIONS[("POST", f"{OA}/apps")] == "admin"
    assert PERMISSIONS[("PUT", f"{OA}/connections/{{conn_id}}/sharing")] == "admin"
    assert PERMISSIONS[("POST", f"{OA}/connections/start")] == "build"


@pytest.mark.asyncio
async def test_permissions_per_role_full_round_trip_and_sharing(project, fake):
    app = make_app(project, fake)
    r = await roles(app)
    v, b, b2, a = r["viewer"], r["builder"], r["builder2"], r["admin"]
    # provider apps: admin only (viewer/builder 403), secret write-only
    assert (await v.post(f"{OA}/apps", json=APP_BODY)).status_code == 403
    assert (await b.post(f"{OA}/apps", json=APP_BODY)).status_code == 403
    created = await a.post(f"{OA}/apps", json=APP_BODY)
    assert created.status_code == 201 and created.json()["client_secret_set"] is True
    assert CANARY_CLIENT_SECRET not in created.text
    for cl in (v, b, a):
        lst = await cl.get(f"{OA}/apps")
        assert lst.status_code == 200 and CANARY_CLIENT_SECRET not in lst.text
    assert (await v.get(f"{OA}/providers")).json()["redirect_uri"] == "http://127.0.0.1:8000/api/v2/oauth/callback"
    assert (await b.put(f"{OA}/apps/google", json=APP_BODY)).status_code == 403
    assert (await b.delete(f"{OA}/apps/google")).status_code == 403
    # connections: viewer cannot list or start
    assert (await v.get(f"{OA}/connections")).status_code == 403
    assert (await v.post(f"{OA}/connections/start", json={"app_id": "google", "purpose": "send",
                                                         "name": "x"})).status_code == 403
    # builder: full browser round trip; a redirect_uri on the callback is ignored
    conn_id, cb = await connect_via_http(b, fake, extra_callback={"redirect_uri": "https://attacker.example/x"})
    assert cb.status_code == 303 and cb.headers["location"].endswith("/settings/connections?oauth=connected")
    assert "attacker.example" not in cb.headers["location"]
    mine = (await b.get(f"{OA}/connections")).json()["connections"]
    assert [c["id"] for c in mine] == [conn_id] and mine[0]["created_by"] == "u_builder"
    # another builder sees nothing, cannot disconnect or re-authorize it, cannot share
    assert (await b2.get(f"{OA}/connections")).json()["connections"] == []
    assert (await b2.post(f"{OA}/connections/{conn_id}/disconnect")).status_code == 404
    assert (await b2.post(f"{OA}/connections/{conn_id}/reauthorize")).status_code == 404
    assert (await b.put(f"{OA}/connections/{conn_id}/sharing", json={"users": ["u_builder2"]})).status_code == 403
    # admin shares; builder2 now sees it but still cannot disconnect (owner or admin only)
    assert (await a.put(f"{OA}/connections/{conn_id}/sharing", json={"users": ["u_builder2"]})).status_code == 200
    assert [c["id"] for c in (await b2.get(f"{OA}/connections")).json()["connections"]] == [conn_id]
    assert (await b2.post(f"{OA}/connections/{conn_id}/disconnect")).status_code == 403
    # an app in use cannot be deleted
    assert (await a.delete(f"{OA}/apps/google")).status_code == 409
    # owner re-authorize starts a new flow for the same connection id
    re = await b.post(f"{OA}/connections/{conn_id}/reauthorize")
    assert re.status_code == 200 and re.json()["connection_id"] == conn_id
    # owner disconnects: revoked at the provider, tokens deleted
    d = await b.post(f"{OA}/connections/{conn_id}/disconnect")
    assert d.status_code == 200 and d.json()["revoked_at_provider"] is True and d.json()["tokens_deleted"] is True
    for c in (v, b, b2, a):
        await c.aclose()


@pytest.mark.asyncio
async def test_callback_from_another_browser_is_refused(project, fake):
    app = make_app(project, fake)
    r = await roles(app)
    a, b = r["admin"], r["builder"]
    await a.post(f"{OA}/apps", json=APP_BODY)
    start = await b.post(f"{OA}/connections/start", json={"app_id": "google", "purpose": "send", "name": "x"})
    loc = fake.authorize(start.json()["authorize_url"])
    q = {k: v[0] for k, v in parse_qs(urlsplit(loc).query).items()}
    other = client(app, "unused")  # a fresh browser: no binding cookie
    cb = await other.get(f"{OA}/callback", params=q)
    assert cb.status_code == 303 and cb.headers["location"].endswith("oauth=state_wrong_session")
    # the state is now consumed: the right browser cannot replay it either
    again = await b.get(f"{OA}/callback", params=q)
    assert again.headers["location"].endswith("oauth=state_unknown")
    assert await app.state.oauth.store.list_connections() == []
    for c in (a, b, other):
        await c.aclose()


@pytest.mark.asyncio
async def test_publish_with_someone_elses_connection_refused(project, fake):
    from agentos.storage.models import FlowRecord

    app = make_app(project, fake)
    r = await roles(app)
    a, b, b2 = r["admin"], r["builder"], r["builder2"]
    await a.post(f"{OA}/apps", json=APP_BODY)
    conn_id, _ = await connect_via_http(b, fake, purpose="read")
    flow = json.loads((Path(__file__).resolve().parents[3] / "examples" / "usecases" / "18-oauth-connections"
                       / "flow.json").read_text(encoding="utf-8").replace("conn_00000000000000a1", conn_id))
    await app.state.storage.flows.put_draft(FlowRecord(**{k: flow[k] for k in ("id", "name", "entrypoint", "nodes",
                                                                                "edges")}))
    refused = await b2.post(f"/api/v2/flows/{flow['id']}/publish", json={"note": "try"})
    assert refused.status_code == 403, refused.text
    assert "may not use this connection" in refused.text
    ok = await b.post(f"/api/v2/flows/{flow['id']}/publish", json={"note": "v1"})
    assert ok.status_code == 200, ok.text
    for c in (a, b, b2):
        await c.aclose()


@pytest.mark.asyncio
async def test_vault_api_hides_and_refuses_reserved_oauth_entries(project, fake):
    app = make_app(project, fake)
    r = await roles(app)
    a, b = r["admin"], r["builder"]
    await a.post(f"{OA}/apps", json=APP_BODY)
    conn_id, _ = await connect_via_http(b, fake)
    keys = await a.get("/api/v2/vault/keys")
    assert keys.status_code == 200 and not [k for k in keys.json() if k["name"].lower().startswith("oauth.")]
    put = await a.post("/api/v2/vault/keys", json={"name": f"OAuth.Conn.{conn_id}.Tokens", "secret": "x"})
    assert put.status_code == 403
    assert (await a.delete(f"/api/v2/vault/keys/oauth.conn.{conn_id}.tokens")).status_code == 403
    assert await app.state.oauth.tokens.get(conn_id) is not None  # untouched
    for c in (a, b):
        await c.aclose()


@pytest.mark.asyncio
async def test_canary_tokens_never_leak(project, fake, tmp_path, caplog):
    from agentos.storage.backup import create_backup
    from agentos.engine.flows.engine import FlowEngine
    from agentos.engine.flows.models import EdgeDefinition, FlowDefinition, NodeDefinition
    from agentos.integrations.notify.service import ChannelEmailTransport
    from agentos.governance.telemetry import reset_telemetry, setup_in_memory_telemetry

    caplog.set_level(logging.DEBUG)
    _, _, span_exp, _ = setup_in_memory_telemetry()
    try:
        app = make_app(project, fake)
        r = await roles(app)
        a, b = r["admin"], r["builder"]
        fake.next_access, fake.next_refresh = [CANARY_ACCESS], [CANARY_REFRESH]
        fake.expires_in = 100  # forces a refresh on first use (the refreshed pair is scanned too)
        texts: list[str] = []

        def keep(resp):
            texts.append(resp.text)
            texts.append(json.dumps(dict(resp.headers)))
            return resp

        keep(await a.post(f"{OA}/apps", json=APP_BODY))
        conn_id, cb = await connect_via_http(b, fake)
        keep(cb)
        assert (await app.state.oauth.tokens.get(conn_id)).access_token == CANARY_ACCESS  # the canary is live
        ch = await a.post("/api/v2/notify/channels", json={
            "type": "email", "name": "gmail", "delivery": "connection", "connection_id": conn_id,
            "from_address": "alice@corp.local", "use_for_flows": True})
        assert ch.status_code == 201, ch.text
        keep(ch)
        flow = FlowDefinition(id="canary_flow", entrypoint="t", nodes={
            "t": NodeDefinition(id="t", type="manual_trigger"),
            "m": NodeDefinition(id="m", type="send_email", pinned_args={"to": "bob@corp.local", "subject": "s",
                                                                         "body": "hello"})},
            edges=[EdgeDefinition(source="t", target="m")])
        st = await FlowEngine(flow, app.state.storage, policy=app.state.security_policy,
                              transport_registry={"send_email": ChannelEmailTransport(app.state.notify)}).run(
            run_id="r_canary", inputs={})
        assert str(st.status).lower().endswith("succeeded") and len(fake.gmail_sent) == 1
        new = await app.state.oauth.tokens.get(conn_id)
        assert new.access_token != CANARY_ACCESS  # refreshed: both generations are scanned
        for path in (f"{OA}/apps", f"{OA}/connections", f"{OA}/providers", "/api/v2/notify/channels",
                     "/api/v2/vault/keys", "/api/v2/audit?limit=500"):
            keep(await a.get(path))
            keep(await b.get(path))
        events = [e.model_dump(mode="json") for e in await app.state.storage.events.list("r_canary")]
        runs = [x.model_dump(mode="json") for x in await app.state.storage.runs.list(limit=100)]
        audit = await app.state.audit.export_jsonl()
        logs = [rec.getMessage() + json.dumps(rec.__dict__, default=str) for rec in caplog.records]
        spans = [json.dumps({"name": s.name, "attrs": dict(s.attributes or {}),
                             "events": [dict(ev.attributes or {}) for ev in s.events]}, default=str)
                 for s in span_exp.get_finished_spans()]
        out = tmp_path / "bk.tar.gz"
        await create_backup(project_path=str(project), out_path=str(out))
        backup = gzip.decompress(out.read_bytes()).decode("latin-1")
        corpus = {"api": "\n".join(texts), "events": json.dumps(events), "runs": json.dumps(runs), "audit": audit,
                  "logs": "\n".join(logs), "spans": "\n".join(spans), "backup": backup}
        assert "oauth.connect.complete" in corpus["audit"] and "oauth.app.create" in corpus["audit"]
        assert corpus["events"].count("sink_committed") >= 1
        for where, text in corpus.items():
            for secret in CANARIES + (new.access_token, new.refresh_token):
                assert secret not in text, f"token material leaked into {where}"
        for c in (a, b):
            await c.aclose()
    finally:
        reset_telemetry()
