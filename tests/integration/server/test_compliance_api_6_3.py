"""Milestone 6.3 API tests: admin-only permissions, fail-closed audit, data map, report, retention, erasure (MOCK)."""

from __future__ import annotations

import datetime as _dt
import io

import pytest
from httpx import ASGITransport, AsyncClient
from pypdf import PdfReader

from agentos.security.access import passwords as pw
from agentos.security.access.permissions import ROLES
from agentos.storage.models import DeploymentRecord, FlowRecord, RunRecord

LEGACY = "compliance-test-legacy-token"
PASSWORD = "violet-harbor-lantern-42"


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.setenv("AGENTOS_INTERNAL_DOMAINS", "corp.local")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\nsecurity:\n  internal_domains:\n    - corp.local\n", encoding="utf-8")
    return tmp_path


def _client(app, **headers) -> AsyncClient:
    return AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://localhost",
        headers={"Host": "localhost", **headers},
    )


async def _token_for(app, username: str, role: str) -> str:
    svc = app.state.access
    if await svc.find_user(username) is None:
        await svc.create_user(username, None, role, PASSWORD)
    u = await svc.find_user(username)
    raw, _ = await svc.create_token(u["id"], f"{username}-pat", 30)
    return raw


@pytest.mark.asyncio
async def test_compliance_routes_are_admin_only(project):
    from agentos_server.app import create_app

    app = create_app(str(project))
    tokens = {role: await _token_for(app, f"u_{role}", role) for role in ROLES}

    endpoints = [
        ("GET", "/api/v2/compliance/data-map", None),
        ("GET", "/api/v2/compliance/data-map/export?format=csv", None),
        ("GET", "/api/v2/compliance/report?format=json", None),
        ("GET", "/api/v2/compliance/retention", None),
        ("PUT", "/api/v2/compliance/retention", {"enabled": True}),
        ("POST", "/api/v2/compliance/retention/run", {}),
        ("POST", "/api/v2/compliance/erasure/preview", {"identifier": "alice@example.com"}),
        ("POST", "/api/v2/compliance/erasure/execute", {"identifier": "alice@example.com", "confirm": True}),
    ]

    # Unauthenticated -> 401
    async with _client(app) as anon:
        for method, path, body in endpoints:
            r = await anon.request(method, path, json=body)
            assert r.status_code == 401, (method, path, r.status_code)

    # viewer / approver / builder -> 403
    for role in ("viewer", "approver", "builder"):
        async with _client(app, Authorization=f"Bearer {tokens[role]}") as c:
            for method, path, body in endpoints:
                r = await c.request(method, path, json=body)
                assert r.status_code == 403, (role, method, path, r.status_code)

    # admin -> succeeds
    async with _client(app, Authorization=f"Bearer {tokens['admin']}") as adm:
        for method, path, body in endpoints:
            r = await adm.request(method, path, json=body)
            assert r.status_code == 200, (method, path, r.status_code, r.text)


@pytest.mark.asyncio
async def test_compliance_api_end_to_end_and_fail_closed(project):
    from agentos_server.app import create_app

    app = create_app(str(project))
    storage = app.state.storage

    # Seed published production flow
    flow = FlowRecord(
        id="comp_flow",
        name="Compliance Demo Flow",
        entrypoint="hook",
        nodes={
            "hook": {"id": "hook", "type": "webhook_trigger", "config": {}},
            "llm1": {"id": "llm1", "type": "llm", "config": {"model": "groq/openai/gpt-oss-20b"}},
            "gate": {"id": "gate", "type": "approval", "config": {"prompt": "Ok?", "approves": {"sink_node": "send", "args": ["body"]}}},
            "send": {"id": "send", "type": "send_email", "config": {}, "pinned_args": {"to": "sec@corp.local"}},
        },
        edges=[
            {"source": "hook", "target": "llm1", "arg_mapping": {"prompt": "payload"}},
            {"source": "llm1", "target": "gate", "arg_mapping": {"body": "completion"}},
            {"source": "gate", "target": "send", "arg_mapping": {"body": "body"}},
        ],
    )
    await storage.flows.put_draft(flow)
    pub = await storage.flows.publish("comp_flow", "a" * 64, "b" * 64, published_by="admin", change_note="v1")
    await storage.deployments.set(
        DeploymentRecord(flow_id="comp_flow", environment="production", version=pub.version, action="promote", deployed_by="admin"),
        None,
    )

    synth = "api.synth.person@example.test"
    await storage.runs.put(
        RunRecord(
            run_id="run_api_1",
            mission_name="comp_flow",
            flow_id="comp_flow",
            flow_version=1,
            status="succeeded",
            outputs={"customer_email": synth},
            created_at=_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=5),
        )
    )
    await storage.events.append("run_api_1", "run_started", {"inputs": {"customer_email": synth}})

    async with _client(app, Authorization=f"Bearer {LEGACY}") as adm:
        # Data map JSON & CSV
        dm = await adm.get("/api/v2/compliance/data-map")
        assert dm.status_code == 200
        assert dm.json()["entry_count"] == 1
        assert dm.json()["entries"][0]["destination"] == "sec@corp.local"

        csv_r = await adm.get("/api/v2/compliance/data-map/export?format=csv")
        assert csv_r.status_code == 200
        assert "sec@corp.local" in csv_r.text

        # Deterministic HTML & PDF reports
        h1 = await adm.get("/api/v2/compliance/report?format=html&generated_at=2026-12-05T10:00:00Z")
        h2 = await adm.get("/api/v2/compliance/report?format=html&generated_at=2026-12-05T10:00:00Z")
        assert h1.status_code == 200 and h1.text == h2.text
        assert "NOT a formal certification" in h1.text

        p1 = await adm.get("/api/v2/compliance/report?format=pdf&generated_at=2026-12-05T10:00:00Z")
        p2 = await adm.get("/api/v2/compliance/report?format=pdf&generated_at=2026-12-05T10:00:00Z")
        assert p1.status_code == 200 and p1.content == p2.content
        assert len(PdfReader(io.BytesIO(p1.content)).pages) >= 1

        # Erasure requires confirm=true
        no_conf = await adm.post("/api/v2/compliance/erasure/execute", json={"identifier": synth, "confirm": False})
        assert no_conf.status_code == 400

        prev = await adm.post("/api/v2/compliance/erasure/preview", json={"identifier": synth})
        assert prev.status_code == 200
        assert prev.json()["total_matches"] == 2

        exe = await adm.post("/api/v2/compliance/erasure/execute", json={"identifier": synth, "confirm": True})
        assert exe.status_code == 200
        assert exe.json()["items_erased"] == 2

        # Identifier never appears in audit export
        aud = await adm.get("/api/v2/audit/export")
        assert aud.status_code == 200
        assert synth not in aud.text

        # Retention update & sweep
        upd = await adm.put(
            "/api/v2/compliance/retention",
            json={"global_policy": {"runs_days": 3, "run_data_days": 3, "inbox_messages_days": 3}},
        )
        assert upd.status_code == 200
        sw = await adm.post("/api/v2/compliance/retention/run", json={})
        assert sw.status_code == 200
        assert sw.json()["runs_deleted"] == 1

        # Fail closed (503) if audit log is missing
        saved_audit = app.state.audit
        app.state.audit = None
        try:
            assert (await adm.post("/api/v2/compliance/retention/run", json={})).status_code == 503
            assert (await adm.post("/api/v2/compliance/erasure/execute", json={"identifier": synth, "confirm": True})).status_code == 503
        finally:
            app.state.audit = saved_audit
