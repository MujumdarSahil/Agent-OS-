"""5.2 test environment (MOCK): a real app on file storage, the 5.1 local fake provider for every Slack / Google call
(127.0.0.1 only), a Slack app connection, an internal approval channel, linked users and a gated flow.

Nothing here contacts a real Slack, Google or Microsoft endpoint. Signing secret and tokens are obviously fake.
"""

from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urlsplit

from httpx import ASGITransport, AsyncClient
from tests.unit.agentos.sso.mfa_login import finish_login  # 6.4: admins pass the MFA step (D2)

from agentos.integrations.approvals.models import IdentityLink, link_id
from agentos.integrations.approvals.render import APPROVE_ACTION
from agentos.integrations.approvals.slack_sig import sign
from agentos.integrations.approvals.store import approval_store_for
from agentos.engine.flows.proxy import MockTransport
from agentos.integrations.notify.channels import SlackChannel
from agentos.integrations.oauth.http import OAuthHttp
from tests.unit.agentos.oauth.fake_provider import CANARY_CLIENT_SECRET, FakeProvider
from agentos_server.app import create_app

LEGACY = "test-token-remote-approvals-5-2"
PASSWORD = "violet-harbor-lantern-42"
SIGNING = "CANARY-SIGNING-SECRET-5f2a9c"  # obviously fake
PUBLIC_URL = "https://agentos.example.test"
TEAM = "T1"
SLACK_IDS = {"alice": "U0ALICE1", "bob": "U0BOB01", "vera": "U0VERA1", "bill": "U0BILL1", "carol": "U0CAROL1"}
ROLES = {"alice": "approver", "bob": "approver", "vera": "viewer", "bill": "builder", "carol": "approver"}
INTERACT = "/api/v2/integrations/slack/interactions"

FLOW = {
    "id": "ticket_reply", "name": "Ticket reply", "entrypoint": "trig",
    "nodes": {"trig": {"id": "trig", "type": "manual_trigger", "config": {}},
              "gate": {"id": "gate", "type": "approval", "pinned_args": {"to": "customer@corp.local"},
                       "config": {"prompt": "Send this reply?", "approves": {"sink_node": "send", "args": ["to", "body"]}}},
              "send": {"id": "send", "type": "send_email", "config": {}, "pinned_args": {"subject": "Re: your ticket"}}},
    "edges": [{"source": "trig", "target": "gate", "arg_mapping": {"body": "payload"}},
              {"source": "gate", "target": "send", "arg_mapping": {"to": "to", "body": "body"}}],
}
# 4.1b shape: the recipient comes from the (untrusted) run input, so a look-alike address is shown with a warning
FLOW_TO = {
    **FLOW, "id": "ticket_reply_to",
    "nodes": {**FLOW["nodes"], "gate": {"id": "gate", "type": "approval", "pinned_args": {"body": "Hello"},
                                        "config": {"prompt": "Send?", "approves": {"sink_node": "send",
                                                                                   "args": ["to", "body"]}}}},
    "edges": [{"source": "trig", "target": "gate", "arg_mapping": {"to": "payload"}},
              {"source": "gate", "target": "send", "arg_mapping": {"to": "to", "body": "body"}}],
}


def set_project_env(monkeypatch, tmp_path, *, public_url: Optional[str] = PUBLIC_URL):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.setenv("AGENTOS_INPROCESS_WORKER", "1")
    monkeypatch.setenv("AGENTOS_INTERNAL_DOMAINS", "corp.local")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_OFFLINE", raising=False)
    if public_url:
        monkeypatch.setenv("AGENTOS_PUBLIC_URL", public_url)
    else:
        monkeypatch.delenv("AGENTOS_PUBLIC_URL", raising=False)
    p = tmp_path / "project"
    p.mkdir()
    (p / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return p


def client(app, **headers) -> AsyncClient:
    # 6.6-pre: https base URL, because the session cookie is Secure whenever AGENTOS_PUBLIC_URL is https
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=True), base_url="https://localhost",
                       headers={"Host": "localhost", **headers})


class Env:
    def __init__(self, app: Any, fake: FakeProvider, mt: MockTransport) -> None:
        self.app, self.fake, self.mt = app, fake, mt
        self.admin = client(app, Authorization=f"Bearer {LEGACY}")
        self.anon = client(app)
        self.users: dict[str, dict] = {}
        self.conn_id = ""
        self.flow: dict = FLOW

    @property
    def store(self) -> Any:
        return approval_store_for(self.app.state.storage)

    async def close(self) -> None:
        await self.admin.aclose()
        await self.anon.aclose()

    # ---------------------------------------------------------------- setup
    async def setup(self, *, link: tuple[str, ...] = ("alice", "bob", "vera", "bill"),
                    settings: Optional[dict] = None, flow: Optional[dict] = None) -> None:
        a = self.app
        self.fake.clients["slack-client"] = CANARY_CLIENT_SECRET
        r = await self.admin.post("/api/v2/oauth/apps", json={"id": "slack", "provider": "slack",
                                                               "client_id": "slack-client",
                                                               "client_secret": CANARY_CLIENT_SECRET})
        assert r.status_code in (200, 201), r.text
        svc = a.state.oauth
        url, binding, _ = await svc.start("slack", "send", "approvals-bot", username="admin", role="admin",
                                          actor="admin", session_hash=None)
        loc = self.fake.authorize(url)
        q = {k: v[0] for k, v in parse_qs(urlsplit(loc).query).items()}
        conn = await svc.callback(state=q.get("state"), code=q.get("code"), error=None, binding_cookie=binding,
                                  session_hash=None)
        self.conn_id = conn.id
        await a.state.notify.save_channel(SlackChannel(name="approvals", delivery="connection",
                                                       connection_id=conn.id, slack_channel_id="C0APPROVE1",
                                                       internal=True))
        r = await self.admin.put("/api/v2/integrations/slack/config",
                                 json={"app_id": "slack", "signing_secret": SIGNING})
        assert r.status_code == 200, r.text
        for name, role in ROLES.items():
            if await a.state.access.find_user(name) is None:
                u = await a.state.access.create_user(name, None, role, PASSWORD)
                await a.state.access.update_user(u["id"], email=f"{name}@corp.local")  # 5.2 approval email address
            self.users[name] = await a.state.access.find_user(name)
        for name in link:
            await self.store.add_link(IdentityLink(id=link_id(TEAM, SLACK_IDS[name]), team_id=TEAM,
                                                   slack_user_id=SLACK_IDS[name], user_id=self.users[name]["id"],
                                                   linked_by="admin", method="admin", created_ts=time.time()))
        self.flow = flow or FLOW
        fid = self.flow["id"]
        r = await self.admin.post("/api/v2/flows", json=self.flow)
        assert r.status_code == 201, r.text
        assert (await self.admin.post(f"/api/v2/flows/{fid}/publish", json={"note": "5.2"})).status_code == 200
        assert (await self.admin.post(f"/api/v2/flows/{fid}/environments/production/promote",
                                      json={"version": 1})).status_code == 200
        r = await self.admin.put(f"/api/v2/flows/{fid}/approval-settings",
                                 json=settings if settings is not None else {"slack": {"channel": "approvals"}})
        assert r.status_code == 200, r.text

    # ---------------------------------------------------------------- runs
    async def start_run(self, inputs: dict) -> str:
        r = await self.admin.post(f"/api/v2/flows/{self.flow['id']}/runs", json={"inputs": inputs})
        assert r.status_code in (200, 201, 202), r.text
        rid = r.json()["run_id"]
        await self.wait_status(rid, "waiting")
        return rid

    async def wait_status(self, rid: str, status: str) -> None:
        for _ in range(300):
            if (await self.admin.get(f"/api/v2/flows/{self.flow['id']}/runs/{rid}")).json()["status"] == status:
                return
            await asyncio.sleep(0.03)
        raise AssertionError(f"run {rid} never reached {status}")

    async def status(self, rid: str) -> str:
        return (await self.admin.get(f"/api/v2/flows/{self.flow['id']}/runs/{rid}")).json()["status"]

    async def decisions(self, rid: str) -> list:
        return [e for e in await self.app.state.storage.events.list(rid, after_seq=0) if e.type == "approval_decision"]

    def last_post(self) -> dict:
        assert self.fake.slack_posts, "no Slack post"
        return self.fake.slack_posts[-1]

    def button_value(self, post: Optional[dict] = None) -> dict:
        post = post or self.last_post()
        actions = [b for b in post["blocks"] if b["type"] == "actions"]
        return json.loads(actions[0]["elements"][0]["value"])

    # ---------------------------------------------------------------- Slack clicks
    @staticmethod
    def payload(value: dict | str, *, user: str = "U0ALICE1", team: str = TEAM, action: str = APPROVE_ACTION) -> dict:
        v = value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))
        return {"type": "block_actions", "user": {"id": user, "team_id": team}, "team": {"id": team},
                "actions": [{"action_id": action, "value": v, "type": "button"}],
                "channel": {"id": "C0APPROVE1"}, "response_url": "https://hooks.slack.com/actions/x"}

    @staticmethod
    def signed(payload: dict, *, secret: str = SIGNING, ts: Optional[int] = None) -> tuple[bytes, dict]:
        body = urlencode({"payload": json.dumps(payload)}).encode()
        t = str(int(time.time()) if ts is None else ts)
        return body, {"X-Slack-Request-Timestamp": t, "X-Slack-Signature": sign(secret, t, body),
                      "Content-Type": "application/x-www-form-urlencoded"}

    async def session(self, username: str) -> tuple[AsyncClient, str]:
        """A browser-like session (cookie) for ``username`` and its CSRF token."""
        c = client(self.app, Origin="http://localhost:5173")
        r = await c.post("/api/v2/auth/login", json={"username": username, "password": PASSWORD})
        r = await finish_login(c, r, username, {})
        assert r.status_code == 200, r.text
        return c, r.json()["me"]["csrf_token"]

    async def click_http(self, payload: dict, **kw: Any) -> Any:
        body, headers = self.signed(payload, **kw)
        return await self.anon.post(INTERACT, content=body, headers=headers)


@asynccontextmanager
async def running(project, fake: FakeProvider, **app_state: Any):
    app = create_app(project_path=str(project))
    app.state.oauth.http = OAuthHttp(allowlist=["127.0.0.1"], rewrite=fake.rewrite)
    for k, v in app_state.items():
        setattr(app.state, k, v)
    mt = MockTransport()
    async with app.router.lifespan_context(app):
        app.state.transport_registry = {"send_email": mt}
        env = Env(app, fake, mt)
        try:
            yield env
        finally:
            await env.close()
