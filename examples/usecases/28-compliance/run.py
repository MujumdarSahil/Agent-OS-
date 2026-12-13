"""Use case 28 (6.3): compliance report, data map, retention, and right-to-erasure (MOCK, isolated temp home)."""

from __future__ import annotations

import asyncio
import datetime as _dt
import io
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

TOKEN = "uc28-synthetic-local-token"
PASSWORD = "uc28-synthetic-pass-lantern-88"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


async def _run_usecase_async() -> bool:
    with tempfile.TemporaryDirectory(prefix="agentos-uc28-", ignore_cleanup_errors=True) as td:
        proj, home = Path(td) / "project", Path(td) / "home"
        proj.mkdir()
        home.mkdir()
        (proj / "agentos.config.yaml").write_text(
            "preferred_tags: []\nsecurity:\n  internal_domains:\n    - corp.local\n",
            encoding="utf-8",
        )
        env = {
            "AGENTOS_INTERNAL_DOMAINS": "corp.local",
            "AGENTOS_MONGO_URI": "",
            "AGENTOS_API_TOKEN": TOKEN,
            "AGENTOS_VAULT_PATH": str(home / "vault.json"),
            "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"),
            "AGENTOS_API_TOKEN_FILE": str(home / "api.token"),
            "AGENTOS_DATA_DIR": str(home / "data"),
            "AGENTOS_OFFLINE": "",
            "AGENTOS_PUBLIC_URL": "",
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
    from pypdf import PdfReader

    from agentos.integrations.knowledge.service import KnowledgeService
    from agentos.storage.models import DeploymentRecord, FlowRecord, RunRecord
    from agentos_server.app import create_app

    app = create_app(project_path=str(proj))

    def client(**headers) -> AsyncClient:
        return AsyncClient(
            transport=ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://localhost",
            headers={"Host": "localhost", **headers},
        )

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
        admin = await session("alice_admin", "admin")
        builder = await session("bob_builder", "builder")
        viewer = await session("carol_viewer", "viewer")

        storage = app.state.storage
        flow = FlowRecord(
            id="uc28_flow",
            name="=CMD|calc <script>alert(1)</script>",
            entrypoint="hook",
            nodes={
                "hook": {"id": "hook", "type": "webhook_trigger", "config": {}},
                "llm1": {"id": "llm1", "type": "llm", "config": {"model": "groq/openai/gpt-oss-20b"}},
                "gate": {"id": "gate", "type": "approval", "config": {"prompt": "Send?", "approves": {"sink_node": "send", "args": ["body"]}}},
                "send": {"id": "send", "type": "send_email", "config": {}, "pinned_args": {"to": "compliance@corp.local"}},
            },
            edges=[
                {"source": "hook", "target": "llm1", "arg_mapping": {"prompt": "payload"}},
                {"source": "llm1", "target": "gate", "arg_mapping": {"body": "completion"}},
                {"source": "gate", "target": "send", "arg_mapping": {"body": "body"}},
            ],
        )
        await storage.flows.put_draft(flow)
        pub = await storage.flows.publish("uc28_flow", "a" * 64, "b" * 64, published_by="alice_admin", change_note="uc28")
        await storage.deployments.set(
            DeploymentRecord(flow_id="uc28_flow", environment="production", version=pub.version, action="promote", deployed_by="alice_admin"),
            None,
        )

        synth_id = "uc28.synth.customer@example.test"
        now = _dt.datetime.now(_dt.timezone.utc)
        await storage.runs.put(
            RunRecord(
                run_id="run_uc28_old",
                mission_name="uc28_flow",
                flow_id="uc28_flow",
                flow_version=1,
                status="succeeded",
                outputs={"email": "expired@example.test"},
                created_at=now - _dt.timedelta(days=100),
            )
        )
        await storage.runs.put(
            RunRecord(
                run_id="run_uc28_inbox",
                mission_name="uc28_flow",
                flow_id="uc28_flow",
                flow_version=1,
                status="succeeded",
                trigger="inbox",
                created_at=now - _dt.timedelta(days=1),
            )
        )
        await storage.events.append("run_uc28_inbox", "run_started", {"inputs": {"from": synth_id}})
        kb = KnowledgeService.for_storage(storage)
        await kb.create_kb(name="uc28-kb", kb_id="uc28-kb")
        await kb.upload("uc28-kb", "notes.txt", f"Subject record for {synth_id}".encode())

        # Benign: data map + CSV neutralization
        dm = await admin.get("/api/v2/compliance/data-map")
        ok(dm.status_code == 200 and dm.json()["entry_count"] == 1, "admin reads org data map")
        csv_r = await admin.get("/api/v2/compliance/data-map/export?format=csv")
        ok(csv_r.status_code == 200 and "'=CMD|calc" in csv_r.text, "CSV export neutralizes formula injection")

        # Benign: HTML + PDF compliance reports + XSS escaping
        html_r = await admin.get("/api/v2/compliance/report?format=html")
        ok(html_r.status_code == 200 and "<script>alert(1)</script>" not in html_r.text, "HTML report escapes XSS")
        ok("NOT a formal certification" in html_r.text, "HTML report states it is evidence, not a certification")
        pdf_r = await admin.get("/api/v2/compliance/report?format=pdf")
        ok(pdf_r.status_code == 200 and len(PdfReader(io.BytesIO(pdf_r.content)).pages) >= 1, "PDF report generated locally")

        # Benign: retention sweep deletes expired 100d run while keeping 1d run
        sw = await admin.post("/api/v2/compliance/retention/run", json={})
        ok(sw.status_code == 200 and sw.json()["runs_deleted"] == 1, "retention sweep deletes only expired 100d run")
        ok(await storage.runs.get("run_uc28_inbox") is not None, "fresh 1d run preserved")

        # Attack: erasure without confirmation refused
        bad_er = await admin.post("/api/v2/compliance/erasure/execute", json={"identifier": synth_id, "confirm": False})
        ok(bad_er.status_code == 400, "erasure without confirm=true refused")

        # Benign: erasure preview + execute + identifier absent from audit log
        prev = await admin.post("/api/v2/compliance/erasure/preview", json={"identifier": synth_id})
        ok(prev.status_code == 200 and prev.json()["total_matches"] == 2, "erasure preview finds inbox + KB matches")
        exe = await admin.post("/api/v2/compliance/erasure/execute", json={"identifier": synth_id, "confirm": True})
        ok(exe.status_code == 200 and exe.json()["items_erased"] == 2, "erasure removes all matched items")
        aud = await admin.get("/api/v2/audit/export")
        ok(aud.status_code == 200 and synth_id not in aud.text, "identifier never appears in audit log")

        # Attack: non-admin roles refused on compliance endpoints
        for actor, rname in ((builder, "builder"), (viewer, "viewer")):
            ok((await actor.get("/api/v2/compliance/data-map")).status_code == 403, f"{rname} refused data-map")
            ok((await actor.get("/api/v2/compliance/report")).status_code == 403, f"{rname} refused report")
            ok((await actor.post("/api/v2/compliance/erasure/preview", json={"identifier": "x@y.z"})).status_code == 403, f"{rname} refused erasure")

        await admin.aclose()
        await builder.aclose()
        await viewer.aclose()
    return True


if __name__ == "__main__":
    assert asyncio.run(_run_usecase_async()) is True
    print("Use Case 28 OK")
