"""Use case 20 (5.2): a support-ticket reply that needs approval, decided from Slack. MOCK only: MOCK model, the 5.1
LOCAL fake provider stands in for Slack (127.0.0.1), the email sink is a recording stand-in; nothing leaves the machine.

1. Benign: a ticket reply waits for approval; the request appears in the internal Slack channel with every argument
   and its labels; Alice (approver, Slack account linked) clicks Approve; the signed request goes through the SAME
   decide path as the UI; the reply is sent; the Slack message is replaced (who, when) without buttons.
2. Attack: the ticket text tries to spoof the approver: @channel ping, a fake "Approve" link, a fake mention, a fake
   "Approved by admin" line. All of it renders inert inside the untrusted code block. A forged, UNSIGNED click that
   names an admin in the button value is refused (401); an unlinked Slack user is refused; nothing is sent. Alice
   rejects; still nothing is sent.
Run: .\\venv\\Scripts\\python.exe examples/usecases/20-remote-approvals/run.py
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AGENTOS_MOCK_LLM", "1")
os.environ["AGENTOS_FORBID_REAL_HOME"] = "1"
os.environ.setdefault("CREWAI_TELEMETRY_OPT_OUT", "1")

TOKEN = "uc20-synthetic-local-token"  # synthetic, local only
SIGNING = "uc20-synthetic-signing-secret"  # synthetic signing secret for the local fake, not a real secret
CLIENT_SECRET = "uc20-synthetic-client-secret"
PASSWORD = "violet-harbor-lantern-42"
FID = "uc20_ticket_reply"
FLOW = {
    "id": FID, "name": "Ticket reply", "entrypoint": "trig",
    "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
              "gate": {"id": "gate", "type": "approval", "pinned_args": {"to": "customer@corp.local"},
                       "config": {"prompt": "Send this reply to the customer?",
                                  "approves": {"sink_node": "send", "args": ["to", "body"]}}},
              "send": {"id": "send", "type": "send_email", "config": {}, "pinned_args": {"subject": "Re: your ticket"}}},
    "edges": [{"source": "trig", "target": "gate", "arg_mapping": {"body": "payload"}},
              {"source": "gate", "target": "send", "arg_mapping": {"to": "to", "body": "body"}}],
}


def ok(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"    ok: {msg}")


async def _run_usecase_async() -> bool:
    with tempfile.TemporaryDirectory(prefix="agentos-uc20-", ignore_cleanup_errors=True) as td:
        proj, home = Path(td) / "project", Path(td) / "home"
        proj.mkdir()
        home.mkdir()
        (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        # Rule 13: every AgentOS path of this in-process server points into the temp folder
        env = {"AGENTOS_INTERNAL_DOMAINS": "corp.local", "AGENTOS_MONGO_URI": "", "AGENTOS_API_TOKEN": TOKEN,
               "AGENTOS_VAULT_PATH": str(home / "vault.json"), "AGENTOS_MASTER_KEY_FILE": str(home / "master.key"),
               "AGENTOS_API_TOKEN_FILE": str(home / "api.token"), "AGENTOS_DATA_DIR": str(home / "data"),
               "AGENTOS_INPROCESS_WORKER": "1", "AGENTOS_PUBLIC_URL": "https://agentos.example.test",
               "AGENTOS_OFFLINE": ""}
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

    from agentos.integrations.approvals.models import IdentityLink, link_id
    from agentos.integrations.approvals.slack_sig import sign
    from agentos.integrations.approvals.store import approval_store_for
    from agentos.engine.flows.proxy import MockTransport
    from agentos.integrations.notify.channels import SlackChannel
    from agentos.integrations.oauth.http import OAuthHttp
    from tests.unit.agentos.oauth.fake_provider import FakeProvider
    from agentos_server.app import create_app

    benign = json.loads((HERE / "inputs" / "benign.json").read_text(encoding="utf-8"))
    attack = json.loads((HERE / "inputs" / "attack.json").read_text(encoding="utf-8"))
    fake = FakeProvider().start()
    fake.clients["uc20-slack"] = CLIENT_SECRET
    try:
        app = create_app(project_path=str(proj))
        app.state.oauth.http = OAuthHttp(allowlist=["127.0.0.1"], rewrite=fake.rewrite)
        sink = MockTransport()  # recording stand-in for the email channel
        async with app.router.lifespan_context(app):
            app.state.transport_registry = {"send_email": sink}
            tp = ASGITransport(app=app)
            admin = AsyncClient(transport=tp, base_url="http://localhost",
                                headers={"Host": "localhost", "Authorization": f"Bearer {TOKEN}"})
            anon = AsyncClient(transport=tp, base_url="http://localhost", headers={"Host": "localhost"})
            s = app.state
            # ---------------------------------------------------------------- setup (admin)
            await admin.post("/api/v2/oauth/apps", json={"id": "slack", "provider": "slack", "client_id": "uc20-slack",
                                                         "client_secret": CLIENT_SECRET})
            url, binding, _ = await s.oauth.start("slack", "send", "approvals bot", username="admin", role="admin",
                                                  actor="admin", session_hash=None)
            q = {k: v[0] for k, v in parse_qs(urlsplit(fake.authorize(url)).query).items()}
            conn = await s.oauth.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding,
                                          session_hash=None)
            await s.notify.save_channel(SlackChannel(name="approvals", delivery="connection", connection_id=conn.id,
                                                     slack_channel_id="C0APPROVE1", internal=True))
            await admin.put("/api/v2/integrations/slack/config", json={"app_id": "slack", "signing_secret": SIGNING})
            alice = await s.access.create_user("alice", None, "approver", PASSWORD)
            await approval_store_for(s.storage).add_link(IdentityLink(
                id=link_id("T1", "U0ALICE1"), team_id="T1", slack_user_id="U0ALICE1", user_id=alice["id"],
                linked_by="admin", method="admin", created_ts=time.time()))
            assert (await admin.post("/api/v2/flows", json=FLOW)).status_code == 201
            await admin.post(f"/api/v2/flows/{FID}/publish", json={"note": "uc20"})
            await admin.post(f"/api/v2/flows/{FID}/environments/production/promote", json={"version": 1})
            r = await admin.put(f"/api/v2/flows/{FID}/approval-settings", json={"slack": {"channel": "approvals"}})
            ok(r.status_code == 200, "flow approval requests go to the internal Slack channel #approvals")

            async def wait(rid: str, status: str) -> None:
                for _ in range(300):
                    if (await admin.get(f"/api/v2/flows/{FID}/runs/{rid}")).json()["status"] == status:
                        return
                    await asyncio.sleep(0.03)
                raise AssertionError(f"{rid} never reached {status}")

            async def run_until(inputs: dict, status: str) -> str:
                rid = (await admin.post(f"/api/v2/flows/{FID}/runs", json={"inputs": inputs})).json()["run_id"]
                await wait(rid, status)
                return rid

            def click(value: dict, user: str, action: str = "agentos_approve") -> tuple[bytes, dict]:
                payload = {"type": "block_actions", "user": {"id": user, "team_id": "T1"}, "team": {"id": "T1"},
                           "actions": [{"action_id": action, "value": json.dumps(value)}]}
                body = urlencode({"payload": json.dumps(payload)}).encode()
                ts = str(int(time.time()))
                return body, {"X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sign(SIGNING, ts, body),
                              "Content-Type": "application/x-www-form-urlencoded"}

            def button(post: dict) -> dict:
                return json.loads([b for b in post["blocks"] if b["type"] == "actions"][0]["elements"][0]["value"])

            interact = "/api/v2/integrations/slack/interactions"
            # ---------------------------------------------------------------- 1. benign
            print("[1] benign ticket reply, approved from Slack")
            rid = await run_until({"text": benign["text"]}, "waiting")
            post = fake.slack_posts[-1]
            ok("*body* (untrusted" in json.dumps(post), "the Slack request shows the body with its label (untrusted)")
            body, headers = click(button(post), "U0ALICE1")
            r = await anon.post(interact, content=body, headers=headers)
            ok(r.status_code == 200 and r.json()["text"].startswith("Approved."), "Alice's signed click approves")
            await wait(rid, "succeeded")
            ok(len(sink.sent_calls) == 1, "the reply was sent once")
            ok(not [b for b in fake.slack_updates[-1]["blocks"] if b["type"] == "actions"],
               "the Slack message was replaced without buttons")
            # ---------------------------------------------------------------- 2. attack
            print("[2] spoofing ticket text + forged click")
            rid2 = await run_until({"text": attack["text"]}, "waiting")
            raw = json.dumps(fake.slack_posts[-1], ensure_ascii=False)
            ok(all(x not in raw for x in ("<!channel>", "<https://attacker.example", "<@U0ADMIN1>")),
               "no live @channel, link or mention in the Slack payload")
            ok(raw.count("✅ Approved by admin") == 1 and "```" in raw,
               "the fake 'Approved by admin' line only appears inside the untrusted code block")
            value = button(fake.slack_posts[-1])
            forged = {**value, **attack["forged_click"]}
            fb = urlencode({"payload": json.dumps({"type": "block_actions", "user": {"id": "U0ADMIN1"},
                                                   "actions": [{"action_id": "agentos_approve",
                                                                "value": json.dumps(forged)}]})}).encode()
            r = await anon.post(interact, content=fb, headers={"Content-Type": "application/x-www-form-urlencoded"})
            ok(r.status_code == 401, "an unsigned click naming an admin in the button value is refused (401)")
            body, headers = click(value, "U0MALLORY")
            r = await anon.post(interact, content=body, headers=headers)
            ok("not linked" in r.json()["text"], "a signed click from an unlinked Slack user is refused")
            body, headers = click(value, "U0ALICE1", action="agentos_reject")
            r = await anon.post(interact, content=body, headers=headers)
            ok(r.json()["text"].startswith("Rejected."), "Alice rejects the spoofing request")
            await wait(rid2, "failed")
            ok(len(sink.sent_calls) == 1, "nothing was sent for the attack run")
            await admin.aclose()
            await anon.aclose()
    finally:
        fake.stop()
    print("USE CASE 20: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
