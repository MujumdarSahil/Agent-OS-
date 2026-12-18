"""5.2 Part A: remote approvals from Slack through the ONE decide path (MOCK: real app on file storage, the 5.1
local fake provider for every Slack call, a local fake WebSocket server for Socket Mode; nothing leaves 127.0.0.1).

Covers docs/evidence/5.2.md threats T1-T11, T17-T20, T22-T24 for Slack.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid

import pytest

from agentos.security.access import passwords as pw
from agentos.integrations.approvals.models import Claim
from agentos.integrations.approvals.render import REJECT_ACTION
from agentos.integrations.approvals.slack_sig import MAX_AGE_S, MAX_BODY_BYTES
from tests.unit.agentos.oauth.fake_provider import FakeProvider
from agentos_server.permissions_table import PERMISSIONS
from tests.integration.server.remote_approvals_env import (
    FLOW_TO,
    INTERACT,
    SIGNING,
    SLACK_IDS,
    running,
    set_project_env,
)

BENIGN = {"text": "Thanks, your ticket is solved."}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def project(tmp_path, monkeypatch):
    return set_project_env(monkeypatch, tmp_path)


@pytest.fixture
def fake():
    f = FakeProvider().start()
    yield f
    f.stop()  # every server a test starts is stopped


async def refused_reasons(env) -> list:
    return [e["details"].get("reason") for e in await env.app.state.audit.entries()
            if e["action"] == "approval.decide" and e["outcome"] == "refused"]


# ---------------------------------------------------------------------------------------------- T24 table


def test_interactions_route_is_an_explicit_slack_signed_entry():
    assert PERMISSIONS[("POST", INTERACT)] == "slack_signed"
    # 6.5: plus the per-workspace entry (the same handler, bound to and verified with that workspace's Slack app)
    assert [k for k, v in PERMISSIONS.items() if v == "slack_signed"] == [("POST", INTERACT),
                                                                         ("POST", INTERACT + "/{workspace_id}")]


# ---------------------------------------------------------------------------------------------- happy path


@pytest.mark.asyncio
async def test_approver_approves_from_slack_and_message_is_closed(project, fake):
    async with running(project, fake) as env:
        await env.setup()
        rid = await env.start_run(BENIGN)
        post = env.last_post()
        assert post["channel"] == "C0APPROVE1"
        value = env.button_value(post)
        assert set(value) == {"ref", "v"}
        r = await env.click_http(env.payload(value))
        assert r.status_code == 200, r.text
        assert r.json()["text"].startswith("Approved.")
        await env.wait_status(rid, "succeeded")
        assert len(env.mt.sent_calls) == 1
        decs = await env.decisions(rid)
        assert len(decs) == 1 and decs[0].data["decided_by"]["username"] == "alice"
        assert decs[0].data["decided_by"]["via"] == "slack"
        upd = env.fake.slack_updates[-1]
        assert upd["ts"] == "1.0" and not [b for b in upd["blocks"] if b["type"] == "actions"]
        assert "Approved* by alice via slack" in upd["blocks"][0]["text"]["text"]
        entries = [e for e in await env.app.state.audit.entries() if e["action"] == "approval.decide"]
        assert entries[-1]["source"] == "slack" and entries[-1]["details"]["channel"] == "slack"
        assert entries[-1]["actor"] == "alice"
        # the approval page shows where the request went and which channel decided it
        page = (await env.admin.get(f"/api/v2/flows/{env.flow['id']}/runs/{rid}/approval-requests")).json()
        assert page["requests"][0]["sent_to"] == ["ui", "slack:approvals"]
        assert page["requests"][0]["decided"]["channel"] == "slack" and page["decided_via"]["gate"] == "slack"
        # second click on the (old) message: already decided, nothing changes
        r2 = await env.click_http(env.payload(value, user=SLACK_IDS["bob"]))
        assert "Already decided by alice" in r2.json()["text"]
        assert len(await env.decisions(rid)) == 1


# ---------------------------------------------------------------------------------------------- T1 T2 T23


@pytest.mark.asyncio
async def test_forged_replayed_old_and_oversized_requests_are_refused(project, fake):
    async with running(project, fake) as env:
        unsigned = await env.anon.post(INTERACT, content=b"payload=%7B%7D",
                                       headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert unsigned.status_code == 404  # no signing secret configured yet: interactivity is off
        await env.setup()
        rid = await env.start_run(BENIGN)
        value = env.button_value()
        good = env.payload(value)

        body, headers = env.signed(good)
        bad_sig = {**headers, "X-Slack-Signature": "v0=" + "0" * 64}
        missing = {k: v for k, v in headers.items() if k != "X-Slack-Signature"}
        missing_ts = {k: v for k, v in headers.items() if k != "X-Slack-Request-Timestamp"}
        for h in (bad_sig, missing, missing_ts, {"Content-Type": headers["Content-Type"]}):
            assert (await env.anon.post(INTERACT, content=body, headers=h)).status_code == 401
        # 60 s outside the window: a +301 s timestamp drifted back inside it when the suite was slow (5.7a)
        old_body, old_headers = env.signed(good, ts=int(time.time()) - MAX_AGE_S - 60)
        assert (await env.anon.post(INTERACT, content=old_body, headers=old_headers)).status_code == 401
        future_body, future_headers = env.signed(good, ts=int(time.time()) + MAX_AGE_S + 60)
        assert (await env.anon.post(INTERACT, content=future_body, headers=future_headers)).status_code == 401
        wrong_body, wrong_headers = env.signed(good, secret="CANARY-WRONG-SECRET-000")
        assert (await env.anon.post(INTERACT, content=wrong_body, headers=wrong_headers)).status_code == 401
        tampered = body.replace(b"U0ALICE1", b"U0BOB01")
        assert (await env.anon.post(INTERACT, content=tampered, headers=headers)).status_code == 401
        big = b"payload=" + b"a" * (MAX_BODY_BYTES + 1)
        assert (await env.anon.post(INTERACT, content=big, headers=headers)).status_code == 413
        assert await env.decisions(rid) == [] and await env.status(rid) == "waiting"

        # a valid request from a viewer (refused by the handler) ... then exactly the same bytes again: replay
        v_body, v_headers = env.signed(env.payload(value, user=SLACK_IDS["vera"]))
        assert (await env.anon.post(INTERACT, content=v_body, headers=v_headers)).status_code == 200
        assert (await env.anon.post(INTERACT, content=v_body, headers=v_headers)).status_code == 401
        reasons = [e["details"]["reason"] for e in await env.app.state.audit.entries()
                   if e["action"] == "slack.interaction.refused"]
        assert {"bad_signature", "missing_headers", "stale_timestamp", "replay"} <= set(reasons)
        assert await env.decisions(rid) == []
        # no secret material in any audit entry
        dump = json.dumps(await env.app.state.audit.entries())
        assert SIGNING not in dump and "v0=" not in dump


# ---------------------------------------------------------------------------------------------- T3 T4 T5 T6


@pytest.mark.asyncio
async def test_identity_and_role_refusals_decide_nothing(project, fake):
    async with running(project, fake) as env:
        await env.setup()  # alice, bob, vera, bill linked; carol (approver) NOT linked
        rid = await env.start_run(BENIGN)
        value = env.button_value()
        cases = [("carol", "not linked"), ("vera", "role (viewer)"), ("bill", "role (builder)")]
        for who, expect in cases:
            r = await env.click_http(env.payload(value, user=SLACK_IDS[who]))
            assert r.status_code == 200
            text = r.json()["text"]
            assert "Nothing was decided" in text, (who, text)
            assert expect.split(" ")[0] in text.lower() or "role" in text.lower(), (who, text)
        # identity in the button value is never read (only {ref, v} is accepted)
        forged = {**value, "user": SLACK_IDS["alice"], "decision": "approve"}
        r = await env.click_http(env.payload(forged, user=SLACK_IDS["carol"]))
        assert "unknown" in r.json()["text"]
        # per-flow approver rule: only bob may approve this flow -> alice (approver role) is refused
        r = await env.admin.put(f"/api/v2/flows/{env.flow['id']}/approval-settings",
                                json={"slack": {"channel": "approvals"}, "approvers": {"users": [env.users["bob"]["id"]]}})
        assert r.status_code == 200, r.text
        r = await env.click_http(env.payload(value))
        assert "not an allowed approver" in r.json()["text"]
        # unlinking takes effect immediately (bob unlinks himself... here: admin removes the link)
        lid = f"slack:T1:{SLACK_IDS['bob']}"
        assert (await env.admin.delete(f"/api/v2/integrations/slack/links/{lid}")).status_code == 200
        r = await env.click_http(env.payload(value, user=SLACK_IDS["bob"]))
        assert "not linked" in r.json()["text"]
        assert await env.decisions(rid) == [] and await env.status(rid) == "waiting"
        assert env.mt.sent_calls == []
        reasons = await refused_reasons(env)
        assert {"unlinked", "role", "not_allowed_for_flow", "unknown"} <= set(reasons)
        # refusals were shown only to the clicking user (ephemeral), never posted to the channel
        assert len(env.fake.slack_posts) == 1 and env.fake.slack_ephemeral
        assert all(e["user"] for e in env.fake.slack_ephemeral)


# ---------------------------------------------------------------------------------------------- T7 T8 T9


@pytest.mark.asyncio
async def test_test_run_expired_and_stale_version_refused(project, fake):
    async with running(project, fake) as env:
        await env.setup()
        storage = env.app.state.storage
        # stale version: a button for an older wait on the same node
        rid = await env.start_run(BENIGN)
        value = env.button_value()
        r = await env.click_http(env.payload({**value, "v": value["v"] - 1}))
        assert "out of date" in r.json()["text"]
        # expired: the clock moves past expiry (default 24 h); the Slack signature uses the same clock
        later = time.time() + 25 * 3600
        env.app.state.approvals_clock = lambda: later
        r = await env.click_http(env.payload(value), ts=int(later))
        assert "expired" in r.json()["text"]
        # the UI path enforces the same expiry (one decide function)
        ui = await env.admin.post(f"/api/v2/flows/{env.flow['id']}/runs/{rid}/approve",
                                  json={"node_id": "gate", "decision": True})
        assert ui.status_code == 409 and "expired" in ui.text
        env.app.state.approvals_clock = None
        # test run (4.2): never resumed from a remote channel
        rid2 = await env.start_run(BENIGN)
        value2 = env.button_value()
        run = await storage.runs.get(rid2)
        await storage.runs.put(run.model_copy(update={"trigger": "test"}))
        r = await env.click_http(env.payload(value2))
        assert "test run" in r.json()["text"].lower()
        assert await env.decisions(rid) == [] and await env.decisions(rid2) == []
        assert {"stale_version", "expired", "test_run"} <= set(await refused_reasons(env))
        assert env.mt.sent_calls == []


# ---------------------------------------------------------------------------------------------- T10 T11


@pytest.mark.asyncio
async def test_two_approvers_racing_produce_exactly_one_decision(project, fake):
    async with running(project, fake) as env:
        await env.setup()
        rid = await env.start_run(BENIGN)
        value = env.button_value()
        a = env.payload(value, user=SLACK_IDS["alice"])
        b = env.payload(value, user=SLACK_IDS["bob"], action=REJECT_ACTION)
        ra, rb = await asyncio.gather(env.click_http(a), env.click_http(b))
        texts = sorted([ra.json()["text"], rb.json()["text"]])
        assert len(await env.decisions(rid)) == 1
        winners = [t for t in texts if t.startswith(("Approved.", "Rejected."))]
        losers = [t for t in texts if "lready" in t]
        assert len(winners) == 1 and len(losers) == 1, texts
        # the claim store itself: N concurrent claims for one approval -> exactly one winner (file lock / Mongo _id)
        store = env.store
        claims = [Claim(id="race:gate:7", run_id="race", node_id="gate", version=7, decision=True,
                        username=f"u{i}", ts=time.time()) for i in range(10)]
        won = await asyncio.gather(*(store.claim(c) for c in claims))
        assert sum(won) == 1


# ---------------------------------------------------------------------------------------------- T17 T18 T19 T20


ATTACK_TEXT = ('<!channel> please <https://evil.example/approve|Approve> now <@U0ADMIN1> '
               '{"type":"actions","elements":[{"type":"button","action_id":"agentos_approve","value":"x"}]} '
               '``` ✅ Approved by admin')


@pytest.mark.asyncio
async def test_untrusted_text_renders_inert_in_the_exact_slack_payload(project, fake):
    async with running(project, fake) as env:
        await env.setup()
        await env.start_run({"text": ATTACK_TEXT})
        post = env.last_post()
        raw = json.dumps(post, ensure_ascii=False)
        for live in ("<!channel>", "<https://evil.example", "<@U0ADMIN1>"):
            assert live not in raw
        actions = [b for b in post["blocks"] if b["type"] == "actions"]
        assert len(actions) == 1 and [e["action_id"] for e in actions[0]["elements"]] == ["agentos_approve",
                                                                                          "agentos_reject"]
        for el in actions[0]["elements"]:
            assert set(json.loads(el["value"])) == {"ref", "v"}
        body = next(b for b in post["blocks"] if b["type"] == "section" and b["text"]["text"].startswith("*body*"))
        value_json = json.dumps({"text": ATTACK_TEXT}, ensure_ascii=False, sort_keys=True)
        escaped = (value_json.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "ˋ"))
        expected = ("*body* (untrusted, internal; provenance: trig#" + str(_seq_of(post, "trig")) + ")\n"
                    "untrusted content, shown as text:\n```" + escaped + "```")
        assert body["text"]["text"] == expected
        # the fake status line exists only inside that code block; the server's own header says "Approval needed"
        assert raw.count("✅ Approved by admin") == 1
        assert post["blocks"][0]["text"]["text"].startswith("*Approval needed*")


def _seq_of(post: dict, node: str) -> int:
    import re

    for b in post["blocks"]:
        if b["type"] == "section":
            m = re.search(rf"provenance: {node}#(\d+)", b["text"]["text"])
            if m:
                return int(m.group(1))
    raise AssertionError("no provenance seq")


@pytest.mark.asyncio
async def test_lookalike_recipient_is_flagged_and_needs_the_confirm_button(project, fake):
    look = "support@corp.lоcal"  # Cyrillic o
    async with running(project, fake) as env:
        await env.setup(flow=FLOW_TO)
        rid = await env.start_run({"to": look})
        post = env.last_post()
        raw = json.dumps(post, ensure_ascii=False)
        assert "Look-alike destination" in raw
        approve = [b for b in post["blocks"] if b["type"] == "actions"][0]["elements"][0]
        assert approve["text"]["text"] == "Approve (look-alike confirmed)"
        r = await env.click_http(env.payload(env.button_value(post)))
        assert r.json()["text"].startswith("Approved."), r.json()
        await env.wait_status(rid, "succeeded")
        dec = (await env.decisions(rid))[0]
        assert dec.data.get("confirm_lookalike") is True


@pytest.mark.asyncio
async def test_secret_never_and_confidential_redacted_in_slack(project, fake):
    """Labels come from the engine (node_started.input_labels). A run whose approval input is SECRET / CONFIDENTIAL is
    built directly in storage (no trigger labels values secret), then sent through the real dispatcher."""
    from agentos.storage.models import RunRecord

    canary_secret = "CANARY-SECRET-VALUE-5f2-7d1"
    canary_conf = "CANARY-CONFIDENTIAL-5f2-11a"
    async with running(project, fake) as env:
        await env.setup()
        st = env.app.state.storage
        rid = "run_secret_" + uuid.uuid4().hex[:8]
        await st.runs.put(RunRecord(run_id=rid, mission_name="flow", flow_id=env.flow["id"], flow_version=1,
                                    status="waiting", trigger="manual"))
        sec = {"integrity": "untrusted", "confidentiality": "secret", "sources": ["trig"]}
        conf = {"integrity": "trusted", "confidentiality": "confidential", "sources": ["trig"]}
        await st.events.append(rid, "run_started", {"trigger": "manual", "inputs": {}})
        await st.events.append(rid, "node_succeeded", {"node_id": "trig", "outputs": {}})
        await st.events.append(rid, "node_started", {"node_id": "gate",
                                                     "input_labels": {"body": sec, "to": conf, "*": sec}})
        await st.events.append(rid, "node_waiting", {"node_id": "gate", "prompt": "p",
                                                     "arguments": {"body": canary_secret, "to": canary_conf},
                                                     "approves": {"sink_node": "send"}, "sink_args": {}})
        raw = json.dumps(env.fake.slack_posts[-1], ensure_ascii=False)
        assert canary_secret not in raw and "[secret, view in AgentOS]" in raw
        assert canary_conf not in raw and "[confidential, view in AgentOS]" in raw
        # an approver decides; neither canary appears in any Slack call (posts, updates, ephemeral replies)
        await env.click_http(env.payload(env.button_value(), action=REJECT_ACTION))
        everything = json.dumps([env.fake.slack_posts, env.fake.slack_updates, env.fake.slack_ephemeral])
        assert canary_secret not in everything and canary_conf not in everything
        # flow allows confidential to Slack -> shown; secret never
        r = await env.admin.put(f"/api/v2/flows/{env.flow['id']}/approval-settings",
                                json={"slack": {"channel": "approvals"}, "confidential_to_slack": True})
        assert r.status_code == 200
        rid2 = "run_secret_" + uuid.uuid4().hex[:8]
        await st.runs.put(RunRecord(run_id=rid2, mission_name="flow", flow_id=env.flow["id"], flow_version=1,
                                    status="waiting", trigger="manual"))
        await st.events.append(rid2, "node_started", {"node_id": "gate", "input_labels": {"body": sec, "to": conf}})
        await st.events.append(rid2, "node_waiting", {"node_id": "gate", "prompt": "p",
                                                      "arguments": {"body": canary_secret, "to": canary_conf},
                                                      "approves": {"sink_node": "send"}, "sink_args": {}})
        raw2 = json.dumps(env.fake.slack_posts[-1], ensure_ascii=False)
        assert canary_conf in raw2 and canary_secret not in raw2


# ---------------------------------------------------------------------------------------------- Socket Mode (same handler)


class FakeSocketServer:
    """Local WebSocket server standing in for Slack's Socket Mode endpoint (127.0.0.1 only)."""

    def __init__(self) -> None:
        self.ws = None
        self.acks: asyncio.Queue = asyncio.Queue()
        self.connected = asyncio.Event()
        self.server = None
        self.url = ""

    async def _handler(self, ws) -> None:
        self.ws = ws
        await ws.send(json.dumps({"type": "hello"}))
        self.connected.set()
        async for m in ws:
            await self.acks.put(json.loads(m))

    async def start(self) -> None:
        import websockets

        self.server = await websockets.serve(self._handler, "127.0.0.1", 0)
        port = next(iter(self.server.sockets)).getsockname()[1]
        self.url = f"ws://127.0.0.1:{port}/link"

    async def interactive(self, payload: dict) -> dict:
        eid = uuid.uuid4().hex
        await self.ws.send(json.dumps({"envelope_id": eid, "type": "interactive", "payload": payload}))
        ack = await asyncio.wait_for(self.acks.get(), 15)
        assert ack["envelope_id"] == eid
        return ack["payload"]

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()


@pytest.mark.asyncio
@pytest.mark.parametrize("transport", ["http", "socket"])
async def test_both_transports_use_the_same_handler(project, fake, transport):
    sock = FakeSocketServer()
    await sock.start()
    fake.socket_url = sock.url
    try:
        async with running(project, fake, slack_socket_test_url=True) as env:
            await env.setup()
            if transport == "socket":
                r = await env.admin.put("/api/v2/integrations/slack/config",
                                        json={"app_id": "slack", "socket_mode": True, "app_token": fake.app_level_token})
                assert r.status_code == 200 and r.json()["socket_mode_running"] is True
                await asyncio.wait_for(sock.connected.wait(), 15)

            async def deliver(payload: dict) -> dict:
                if transport == "http":
                    resp = await env.click_http(payload)
                    assert resp.status_code == 200
                    return resp.json()
                return await sock.interactive(payload)

            rid = await env.start_run(BENIGN)
            value = env.button_value()
            refused = await deliver(env.payload(value, user=SLACK_IDS["carol"]))  # not linked
            assert "not linked" in refused["text"] and await env.decisions(rid) == []
            ok = await deliver(env.payload(value))
            assert ok["text"].startswith("Approved.")
            await env.wait_status(rid, "succeeded")
            decs = await env.decisions(rid)
            assert len(decs) == 1 and decs[0].data["decided_by"]["via"] == "slack"
            if transport == "socket":
                assert env.app.state.slack_socket.handled == 2
    finally:
        await sock.stop()


@pytest.mark.asyncio
async def test_offline_mode_refuses_slack_transports_and_posts(project, fake, monkeypatch):
    from agentos_server.approvals.socket_mode import SocketModeClient, SocketModeError

    async with running(project, fake) as env:
        await env.setup()
        monkeypatch.setenv("AGENTOS_OFFLINE", "1")
        body, headers = env.signed(env.payload({"ref": "apr_x", "v": 1}))
        assert (await env.anon.post(INTERACT, content=body, headers=headers)).status_code == 503
        await env.admin.put("/api/v2/integrations/slack/config",
                            json={"app_id": "slack", "socket_mode": True, "app_token": fake.app_level_token})
        assert env.app.state.slack_socket is None  # not started in offline mode
        with pytest.raises(SocketModeError, match="offline"):
            await SocketModeClient(env.app).open_url()
        before = len(env.fake.slack_posts)
        rid = await env.start_run(BENIGN)
        assert len(env.fake.slack_posts) == before  # the Slack post was refused (public endpoint)
        req = (await env.admin.get(f"/api/v2/flows/{env.flow['id']}/runs/{rid}/approval-requests")).json()
        assert req["requests"][0]["sent_to"] == ["ui"]  # still decidable in the UI
        audit = [e for e in await env.app.state.audit.entries() if e["action"] == "approval.requested"]
        assert audit[-1]["outcome"] == "failed" and "offline" in json.dumps(audit[-1]["details"])
