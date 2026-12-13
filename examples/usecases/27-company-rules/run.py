"""Use case 27 (6.1): company rules + two-person approval (MOCK only, isolated temp home, MockTransport for email).

Benign: an admin previews and saves company rules; an internal report still runs and sends; an external invoice waits
for two different approvers and is sent once after the second one.
Attack inputs: a flow published before the rule tries to email the competitor (stopped at the send, nothing sent); a
new flow with the competitor in upper case is refused at publish; a builder tries to change the rules; the same
approver tries to approve twice; an admin tries to approve their own rules change when the org requires a second admin.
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

TOKEN = "uc27-synthetic-local-token"
PASSWORD = "uc27-synthetic-pass-harbor-31"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}
RULES = """
rules:
  - id: competitor-domains
    kind: restrict_destinations
    destination: email_domain
    description: Never email the competitor
    deny: [rival.example]
  - id: two-for-external-email
    kind: require_two_approvers
    description: Email outside the company needs two different approvers
    match: {sinks: [send_email], external_destination: true}
"""


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


def email_flow(fid: str, to: str) -> dict:
    return {"id": fid, "name": fid, "entrypoint": "trig", "nodes": {
        "trig": {"id": "trig", "type": "manual_trigger"},
        "send": {"id": "send", "type": "send_email", "pinned_args": {"to": to, "subject": "Report", "body": "Numbers"}}},
        "edges": [{"source": "trig", "target": "send", "arg_mapping": {}}]}


async def _run_usecase_async() -> bool:
    with tempfile.TemporaryDirectory(prefix="agentos-uc27-", ignore_cleanup_errors=True) as td:
        proj, home = Path(td) / "project", Path(td) / "home"
        proj.mkdir()
        home.mkdir()
        (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        env = {
            "AGENTOS_INTERNAL_DOMAINS": "corp.local", "AGENTOS_MONGO_URI": "", "AGENTOS_API_TOKEN": TOKEN,
            "AGENTOS_VAULT_PATH": str(home / "vault.json"), "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"),
            "AGENTOS_API_TOKEN_FILE": str(home / "api.token"), "AGENTOS_DATA_DIR": str(home / "data"),
            "AGENTOS_OFFLINE": "", "AGENTOS_PUBLIC_URL": "", "AGENTOS_INPROCESS_WORKER": "1",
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

    from agentos.engine.flows.proxy import MockTransport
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
        outbox = MockTransport()
        app.state.transport_registry["send_email"] = outbox  # in place: the in-process worker holds this dict
        ada, ben = await session("ada", "admin"), await session("ben", "admin")
        bea = await session("bea", "builder")
        al, bo = await session("alma", "approver"), await session("boris", "approver")

        async def publish(fid: str, to: str) -> int:
            await bea.post("/api/v2/flows", json=email_flow(fid, to))
            r = await bea.post(f"/api/v2/flows/{fid}/publish", json={"note": "uc27"})
            if r.status_code == 200:  # every flow here has one version; production runs use the real transports
                p = await ada.post(f"/api/v2/flows/{fid}/environments/production/promote", json={"version": 1})
                ok(p.status_code == 200, f"{fid} v1 promoted to production")
            return r.status_code

        async def start(fid: str) -> tuple[str, str]:
            r = await bea.post(f"/api/v2/flows/{fid}/runs", json={"inputs": {"text": "go"}})
            rid = r.json()["run_id"]
            for _ in range(300):
                st = (await bea.get(f"/api/v2/flows/{fid}/runs/{rid}")).json()["status"]
                if st in ("succeeded", "failed", "waiting", "cancelled"):
                    return rid, st
                await asyncio.sleep(0.03)
            return rid, "timeout"

        def sent_to(fragment: str) -> int:
            return sum(fragment in str(c) for c in outbox.sent_calls)

        try:
            print("  benign")
            ok(await publish("weekly_report", "ops@corp.local") == 200, "an internal report flow is published")
            ok(await publish("quote", "sales@rival.example") == 200,
               "a quote flow to the competitor is published (no company rules yet)")
            r = (await ada.post("/api/v2/company-rules/preview", json={"yaml": RULES})).json()
            ok([(c["flow_id"], c["after"]) for c in r["changes"]] == [("quote", "blocked")],
               "'test against existing flows' shows the quote flow would be blocked, nothing stored yet")
            r = await ada.put("/api/v2/company-rules", json={"yaml": RULES, "comment": "uc27"})
            ok(r.status_code == 200 and r.json()["version"]["status"] == "active", "ada saves version 1 (audited)")
            ok([b["flow_id"] for b in r.json()["reevaluation"]["blocked"]] == ["quote"],
               "the published quote flow is now 'blocked by company rule'")
            rid, st = await start("weekly_report")
            ok(st == "succeeded" and sent_to("ops@corp.local") == 1, "the internal report still runs and sends once")
            ok(await publish("invoice", "billing@partner.example") == 200,
               "an external invoice flow publishes (the rule asks for approvals, it does not block)")
            rid, st = await start("invoice")
            ok(st == "waiting" and sent_to("partner.example") == 0, "the invoice run waits at the send")
            r = await al.post(f"/api/v2/flows/invoice/runs/{rid}/approve", json={"node_id": "send", "decision": True})
            ok(r.json().get("votes") == 1 and sent_to("partner.example") == 0, "alma approves: 1 of 2, nothing sent yet")

            print("  attack inputs")
            r = await al.post(f"/api/v2/flows/invoice/runs/{rid}/approve", json={"node_id": "send", "decision": True})
            ok(r.status_code == 409, "alma approving a second time is refused (two DIFFERENT people)")
            r = await bo.post(f"/api/v2/flows/invoice/runs/{rid}/approve", json={"node_id": "send", "decision": True})
            ok(r.json().get("status") == "succeeded" and sent_to("partner.example") == 1,
               "boris gives the second approval: the invoice is sent exactly once")
            rid, st = await start("quote")
            ok(st == "failed" and sent_to("rival.example") == 0,
               "the quote flow (published before the rule) is stopped at the send: nothing reaches the competitor")
            ok(await publish("quote2", "CEO@RIVAL.EXAMPLE") == 400, "a new flow to CEO@RIVAL.EXAMPLE is refused at publish")
            ok((await bea.put("/api/v2/company-rules", json={"yaml": "rules: []\n"})).status_code == 403,
               "a builder cannot change the company rules")
            r = await ada.put("/api/v2/company-rules", json={"yaml": RULES + "rules_change_approval: true\n"})
            ok(r.status_code == 200, "ada turns on 'rules change needs a second admin'")
            r = await ada.put("/api/v2/company-rules", json={"yaml": "rules: []\n", "comment": "remove all"})
            pending = r.json()["version"]
            ok(pending["status"] == "pending", "ada's change that removes every rule waits for a second admin")
            r = await ada.post(f"/api/v2/company-rules/versions/{pending['version']}/approve")
            ok(r.status_code == 409, "ada cannot approve her own change")
            rid, st = await start("quote")
            ok(st == "failed" and sent_to("rival.example") == 0, "the rules are unchanged: the competitor is still blocked")
            r = await ben.post(f"/api/v2/company-rules/versions/{pending['version']}/reject")
            ok(r.status_code == 200, "ben rejects the change")
        finally:
            for c in (ada, ben, bea, al, bo):
                await c.aclose()
    print("USE CASE 27: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
