"""Review of an agent step that was interrupted after a send, through the real app (MOCK: file storage, scripted
model, in-memory transport, local fake Slack provider; nothing leaves 127.0.0.1).

Evidence: docs/evidence/fix-agent-resume-duplicate-send.md
"""

from __future__ import annotations

import json

import pytest

from agentos.engine.flows.models import FlowDefinition
from agentos.integrations.approvals.render import APPROVE_ACTION, REJECT_ACTION
from agentos.security.access import passwords as pw
from agentos.storage.models import RunRecord
from tests.integration.server.remote_approvals_env import running, set_project_env
from tests.unit.agentos.flows.test_agent_resume_duplicate_send import DONE, engine, script, sent_events
from tests.unit.agentos.oauth.fake_provider import FakeProvider

CUSTOMER = "jane.roe.77@customer-mail.example"  # synthetic
FLOW = {
    "id": "notify", "name": "Notify", "entrypoint": "agent", "edges": [],
    "nodes": {"agent": {"id": "agent", "type": "agent", "config": {"role": "Notifier", "tools": ["send_email"]},
                        "pinned_args": {"send_email.to": "secops@corp.local"}}},
}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def fake():
    f = FakeProvider().start()
    yield f
    f.stop()


async def parked(env) -> str:
    """The log of a run whose agent sent one email and was then interrupted, resumed once by the real engine."""
    await env.setup(flow=FLOW)
    storage = env.app.state.storage
    await storage.runs.put(RunRecord(run_id="r1", mission_name="notify", flow_id="notify", flow_version=1,
                                     status="running", environment="production"))
    await storage.events.append("r1", "run_started", {"flow_id": "notify", "entrypoint": "agent", "inputs": {}})
    await storage.events.append("r1", "node_started", {"node_id": "agent"})
    for t, d in sent_events("agent", "k1", f"about {CUSTOMER}"):
        await storage.events.append("r1", t, d)
    st = await engine(FlowDefinition(**FLOW), storage, env.mt, script(DONE)).resume("r1")
    assert st.status.value == "waiting"
    return "r1"


@pytest.mark.asyncio
@pytest.mark.parametrize("action,status,word", [(APPROVE_ACTION, "succeeded", "Accepted (nothing sent again)"),
                                                (REJECT_ACTION, "failed", "Run stopped")])
async def test_review_from_slack_never_sends_and_shows_no_arguments(tmp_path, monkeypatch, fake, action, status, word):
    async with running(set_project_env(monkeypatch, tmp_path), fake) as env:
        rid = await parked(env)
        post = env.last_post()
        raw = json.dumps(post)
        assert "Review needed" in raw and "send_email: sent" in raw
        assert CUSTOMER not in raw and "secops@corp.local" not in raw
        r = await env.click_http(env.payload(env.button_value(post), action=action))
        assert r.status_code == 200, r.text
        assert await env.status(rid) == status
        assert env.mt.sent_calls == []  # the seeded send is in the log only; the decision itself sent nothing
        upd = env.fake.slack_updates[-1]
        assert word in upd["blocks"][0]["text"]["text"] and not [b for b in upd["blocks"] if b["type"] == "actions"]
        decs = await env.decisions(rid)
        assert len(decs) == 1 and decs[0].data["review"] == "committed_sink_needs_review"


@pytest.mark.asyncio
async def test_review_arguments_are_tokenized_in_events_and_resolved_for_the_approver(tmp_path, monkeypatch, fake):
    async with running(set_project_env(monkeypatch, tmp_path), fake) as env:
        rid = await parked(env)
        events = await env.app.state.storage.events.list(rid, after_seq=0)
        wait = next(e for e in events if e.type == "node_waiting")
        assert CUSTOMER not in json.dumps(wait.data) and "[[pii:email:" in json.dumps(wait.data)
        r = await env.admin.post(f"/api/v2/flows/notify/runs/{rid}/approval-values", json={"node_id": "agent"})
        assert r.status_code == 200, r.text
        assert r.json()["sinks"][0]["args"]["body"] == f"about {CUSTOMER}"
        reveals = [e for e in await env.app.state.audit.entries() if e["action"] == "pii.reveal"]
        assert reveals and CUSTOMER not in str(reveals)
