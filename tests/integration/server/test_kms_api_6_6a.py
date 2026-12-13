"""6.6a key management API (MOCK: File storage, temp home; AWS KMS via moto, an in-process emulator, not LIVE AWS).

GET /api/v2/system/kms and POST /api/v2/system/kms/rotate: instance admins only; rotate needs a browser session with
CSRF (API tokens are refused) and is audited in the instance chain; the status never contains key material or
wrapped ciphertext.
"""

from __future__ import annotations

import asyncio

import pytest
from httpx import ASGITransport, AsyncClient

from agentos.security.access import passwords as pw

LEGACY = "kms-api-test-legacy-token"
PASSWORD = "amber-quarry-lantern-77"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def aws_project(tmp_path, monkeypatch):
    moto = pytest.importorskip("moto")
    pytest.importorskip("boto3")
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_V1_NO_AUTH", raising=False)
    for k in ("AGENTOS_KMS_PROVIDER", "AGENTOS_KMS_KEY_ID", "AGENTOS_KMS_FALLBACK_LOCAL", "AGENTOS_MASTER_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    with moto.mock_aws():
        import boto3

        kid = boto3.client("kms", region_name="us-east-1").create_key()["KeyMetadata"]["Arn"]
        from agentos.security.kms.ops import migrate_instance

        asyncio.run(migrate_instance(project_path=str(tmp_path), to="aws", key_id=kid, by="test",
                                     backup_dir=str(tmp_path / "pre"), passphrase="pp", remove_local_key=True))
        monkeypatch.setenv("AGENTOS_KMS_PROVIDER", "aws")
        monkeypatch.setenv("AGENTOS_KMS_KEY_ID", kid)
        yield tmp_path, kid


def _client(app, **headers) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", **headers})


async def _login(c: AsyncClient, username: str) -> dict:
    from tests.unit.agentos.sso.mfa_login import finish_login

    r = await c.post("/api/v2/auth/login", json={"username": username, "password": PASSWORD}, headers=UI)
    r = await finish_login(c, r, username, UI)
    assert r.status_code == 200, r.text
    return r.json()["me"]


@pytest.mark.asyncio
async def test_kms_status_and_rotate_are_instance_admin_session_only_and_audited(aws_project):
    from agentos_server.app import create_app

    project, kid = aws_project
    app = create_app(str(project))
    async with app.router.lifespan_context(app):
        svc = app.state.access
        root = await svc.create_user("root", None, "admin", PASSWORD)
        await svc.create_user("vera", None, "viewer", PASSWORD)
        root_pat = (await svc.create_token(root["id"], "root-pat", 30))[0]

        async with _client(app) as c:
            me = await _login(c, "root")
            csrf = {**UI, "X-AgentOS-CSRF": me.get("csrf_token") or ""}
            r = await c.get("/api/v2/system/kms", headers=csrf)
            assert r.status_code == 200, r.text
            st = r.json()
            assert st["mode"] == "kms" and st["provider"] == "aws" and st["health"] == "ok"
            assert st["local_key_present"] is False
            assert {s["scope"] for s in st["scopes"]} >= {"_system", "default"}
            assert "wrapped" not in r.text

            assert (await c.post("/api/v2/system/kms/rotate", headers=UI)).status_code == 403  # no CSRF
            r = await c.post("/api/v2/system/kms/rotate", headers=csrf)
            assert r.status_code == 200, r.text
            assert r.json()["rotated"] >= 2
            st2 = (await c.get("/api/v2/system/kms", headers=csrf)).json()
            assert all([v["state"] for v in s["versions"]][-2:] == ["retired", "active"] for s in st2["scopes"])
            assert st2["last_rotation"] is not None

        async with _client(app, Authorization=f"Bearer {root_pat}") as c:  # API token: may read, may not rotate
            assert (await c.get("/api/v2/system/kms")).status_code == 200
            assert (await c.post("/api/v2/system/kms/rotate")).status_code == 403

        async with _client(app) as c:  # a viewer is not an instance admin
            me = await _login(c, "vera")
            csrf = {**UI, "X-AgentOS-CSRF": me.get("csrf_token") or ""}
            assert (await c.get("/api/v2/system/kms", headers=csrf)).status_code == 403
            assert (await c.post("/api/v2/system/kms/rotate", headers=csrf)).status_code == 403

        entries = await app.state.system_audit.entries()
        actions = [e["action"] for e in entries]
        assert "kms.rotate.start" in actions and "kms.rotate.complete" in actions
        assert kid not in str(entries)  # the audit carries a fingerprint, never the raw key id
        assert (await app.state.system_audit.verify())["status"] == "ok"


FLOW = {
    "id": "kms_flow", "name": "kms", "entrypoint": "trig",
    "nodes": {
        "trig": {"id": "trig", "type": "manual_trigger", "config": {}},
        "gate": {"id": "gate", "type": "approval",
                 "config": {"prompt": "Review", "approves": {"sink_node": "send", "args": ["body"]}}},
        "send": {"id": "send", "type": "send_email", "config": {},
                 "pinned_args": {"to": "support@corp.local", "subject": "Ticket"}},
    },
    "edges": [{"source": "trig", "target": "gate", "arg_mapping": {"body": "payload"}},
              {"source": "gate", "target": "send", "arg_mapping": {"body": "body"}}],
}


@pytest.mark.asyncio
async def test_rotation_while_a_run_waits_for_approval_then_the_run_completes(aws_project, monkeypatch):
    from agentos.engine.flows.proxy import MockTransport
    from agentos_server.app import create_app

    monkeypatch.setenv("AGENTOS_INPROCESS_WORKER", "1")
    monkeypatch.setenv("AGENTOS_INTERNAL_DOMAINS", "corp.local")
    project, _kid = aws_project
    mt = MockTransport()
    app = create_app(str(project))
    async with app.router.lifespan_context(app):
        app.state.transport_registry = {"send_email": mt}
        await app.state.access.create_user("root", None, "admin", PASSWORD)
        async with _client(app, Authorization=f"Bearer {LEGACY}") as c:
            assert (await c.post("/api/v2/flows", json=FLOW)).status_code == 201
            assert (await c.post("/api/v2/flows/kms_flow/publish", json={"note": "kms"})).status_code == 200
            assert (await c.post("/api/v2/flows/kms_flow/environments/production/promote",
                                 json={"version": 1})).status_code == 200
            r = await c.post("/api/v2/flows/kms_flow/runs", json={"inputs": {"text": "please review"}})
            assert r.status_code == 201, r.text
            run_id = r.json()["run_id"]
            for _ in range(150):
                events = (await c.get(f"/api/v2/flows/kms_flow/runs/{run_id}/events")).json()
                if any(e["type"] == "node_waiting" for e in events):
                    break
                await asyncio.sleep(0.1)
            else:
                pytest.fail("run never reached the approval")
        async with _client(app) as s:  # rotate while the run waits
            me = await _login(s, "root")
            r = await s.post("/api/v2/system/kms/rotate", headers={**UI, "X-AgentOS-CSRF": me.get("csrf_token") or ""})
            assert r.status_code == 200, r.text
        async with _client(app, Authorization=f"Bearer {LEGACY}") as c:
            r = await c.post(f"/api/v2/flows/kms_flow/runs/{run_id}/approve", json={"node_id": "gate", "decision": True})
            assert r.status_code == 200, r.text
            assert r.json()["status"] == "succeeded"
        assert (await app.state.audit.verify())["status"] == "ok"  # one chain across the rotation
    assert len(mt.sent_calls) == 1
