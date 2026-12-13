"""5.2 Part B: approval requests by email (MOCK: real app on file storage; SMTP to a LOCAL aiosmtpd server on
127.0.0.1; Slack through the 5.1 local fake provider). No approve-by-reply, no one-click link: the email carries a
single-use reference in the URL fragment; deciding needs a login session + CSRF + an allowed approver.

Covers docs/evidence/5.2.md T8, T13-T16, T20-T22, T25 and D11 (reminders).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import socket
import time
from types import SimpleNamespace as NS

import pytest

from agentos.security.access import passwords as pw
from agentos.integrations.notify.channels import EmailChannel
from tests.unit.agentos.oauth.fake_provider import FakeProvider
from tests.integration.server.remote_approvals_env import FLOW, running, set_project_env

aiosmtpd = pytest.importorskip("aiosmtpd")
from aiosmtpd.controller import Controller  # noqa: E402

ATTACK = '<img src="https://evil.example/p.png"><script>alert(1)</script><a href="https://evil.example">Approve</a>'
LINK_RE = re.compile(r"/approvals/r#([A-Za-z0-9_\-]+)")


class _Handler:
    def __init__(self) -> None:
        self.messages: list = []

    async def handle_DATA(self, server, session, envelope):  # noqa: N802
        from email import message_from_bytes, policy

        raw = envelope.original_content or envelope.content
        self.messages.append(NS(rcpt=list(envelope.rcpt_tos), msg=message_from_bytes(raw, policy=policy.default)))
        return "250 Message accepted"


@pytest.fixture
def smtp():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    h = _Handler()
    c = Controller(h, hostname="127.0.0.1", port=port)
    c.start()
    yield NS(handler=h, port=port)
    c.stop()  # every server a test starts is stopped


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
    f.stop()


def parts(m) -> tuple[str, str]:
    text = html = ""
    for p in m.msg.walk():
        if p.get_content_type() == "text/plain":
            text = p.get_content()
        elif p.get_content_type() == "text/html":
            html = p.get_content()
    return text, html


def ref_of(m) -> str:
    return LINK_RE.search(parts(m)[0]).group(1)


async def email_env(env, smtp, *, recipients=("alice",), approvers=None, slack=False):
    env.app.state.notify.smtp_allowlist = ["127.0.0.1"]
    await env.app.state.notify.save_channel(EmailChannel(
        name="approvals-mail", host="127.0.0.1", port=smtp.port, security="none", allow_insecure_local=True,
        from_address="agentos@corp.local"))
    await env.setup(settings={"slack": {"channel": "approvals"}} if slack else {})
    settings: dict = {"email": {"channel": "approvals-mail", "recipients": [env.users[n]["id"] for n in recipients]}}
    if slack:
        settings["slack"] = {"channel": "approvals"}
    if approvers is not None:
        settings["approvers"] = {"users": [env.users[n]["id"] for n in approvers]}
    r = await env.admin.put(f"/api/v2/flows/{FLOW['id']}/approval-settings", json=settings)
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_email_link_needs_login_csrf_and_an_approver_and_is_single_use(project, fake, smtp):
    async with running(project, fake) as env:
        await email_env(env, smtp, recipients=("alice", "bob"))
        rid = await env.start_run({"text": ATTACK})
        assert len(smtp.handler.messages) == 2  # one email (and one reference) per recipient
        by_rcpt = {m.rcpt[0]: m for m in smtp.handler.messages}
        assert set(by_rcpt) == {"alice@corp.local", "bob@corp.local"}
        m = by_rcpt["alice@corp.local"]
        text, html = parts(m)
        # HTML escaped, no remote images, the only link is the AgentOS page; plain text has no markup
        assert "<img" not in html and "<script" not in html and 'href="https://evil' not in html
        assert "&lt;img src=" in html and html.count("<a ") == 1
        # plain text: the untrusted value is shown verbatim (plain text renders no markup), no link but ours
        assert "replies are not read" in text and text.count("https://agentos.example.test/approvals/r#") == 1
        ref = ref_of(m)
        assert len(ref) >= 22  # 16 random bytes, urlsafe
        decide = {"ref": ref, "decision": True}

        # the reference alone grants nothing: no session -> 401
        assert (await env.anon.post("/api/v2/approvals/email/decide", json=decide)).status_code == 401
        # a logged-in viewer is refused (approve capability)
        vc, vcsrf = await env.session("vera")
        r = await vc.post("/api/v2/approvals/email/decide", json=decide, headers={"X-AgentOS-CSRF": vcsrf})
        assert r.status_code == 403
        # an approver without the CSRF header is refused
        ac, acsrf = await env.session("alice")
        assert (await ac.post("/api/v2/approvals/email/decide", json=decide)).status_code == 403
        assert await env.decisions(rid) == []
        # open (no decision) + decide with session + CSRF
        o = await ac.post("/api/v2/approvals/email/open", json={"ref": ref}, headers={"X-AgentOS-CSRF": acsrf})
        assert o.status_code == 200 and o.json()["run_id"] == rid
        assert o.headers["referrer-policy"] == "no-referrer"
        r = await ac.post("/api/v2/approvals/email/decide", json=decide, headers={"X-AgentOS-CSRF": acsrf})
        assert r.status_code == 200, r.text
        assert r.headers["referrer-policy"] == "no-referrer"
        await env.wait_status(rid, "succeeded")
        dec = (await env.decisions(rid))[0]
        assert dec.data["decided_by"]["username"] == "alice" and dec.data["decided_by"]["via"] == "email"
        entry = [e for e in await env.app.state.audit.entries() if e["action"] == "approval.decide"][-1]
        assert entry["details"]["channel"] == "email" and entry["source"] == "email"
        # reused reference, and bob's reference (closed by the decision) are refused
        r = await ac.post("/api/v2/approvals/email/decide", json=decide, headers={"X-AgentOS-CSRF": acsrf})
        assert r.status_code == 404
        bob_ref = ref_of(by_rcpt["bob@corp.local"])
        bc, bcsrf = await env.session("bob")
        r = await bc.post("/api/v2/approvals/email/decide", json={"ref": bob_ref, "decision": False},
                          headers={"X-AgentOS-CSRF": bcsrf})
        assert r.status_code == 404 and len(await env.decisions(rid)) == 1
        for c in (vc, ac, bc):
            await c.aclose()


@pytest.mark.asyncio
async def test_forwarded_link_expired_link_and_reference_never_logged(project, fake, smtp, caplog):
    caplog.set_level(logging.DEBUG)
    async with running(project, fake) as env:
        await email_env(env, smtp, recipients=("alice",), approvers=("alice",))
        rid = await env.start_run({"text": "hello"})
        ref = ref_of(smtp.handler.messages[-1])
        # forwarded to carol (an approver, but not allowed for this flow): logging in is not enough
        cc, ccsrf = await env.session("carol")
        r = await cc.post("/api/v2/approvals/email/decide", json={"ref": ref, "decision": True},
                          headers={"X-AgentOS-CSRF": ccsrf})
        assert r.status_code == 403 and "not an allowed approver" in r.text
        # expired: the link expires with the approval
        later = time.time() + 25 * 3600
        env.app.state.approvals_clock = lambda: later
        ac, acsrf = await env.session("alice")
        r = await ac.post("/api/v2/approvals/email/open", json={"ref": ref}, headers={"X-AgentOS-CSRF": acsrf})
        assert r.status_code == 404
        assert await env.decisions(rid) == []
        # the reference and its hash appear nowhere: audit chain, run events, approval records, log records
        h = hashlib.sha256(ref.encode()).hexdigest()
        audit = json.dumps(await env.app.state.audit.entries())
        events = json.dumps([e.data for e in await env.app.state.storage.events.list(rid, after_seq=0)], default=str)
        page = (await env.admin.get(f"/api/v2/flows/{FLOW['id']}/runs/{rid}/approval-requests")).text
        logs = "\n".join(r.getMessage() for r in caplog.records)
        for blob in (audit, events, page, logs):
            assert ref not in blob and h not in blob
        for c in (cc, ac):
            await c.aclose()


@pytest.mark.asyncio
async def test_recipients_must_be_approver_users_with_an_email(project, fake, smtp):
    async with running(project, fake) as env:
        await email_env(env, smtp)
        url = f"/api/v2/flows/{FLOW['id']}/approval-settings"
        for bad in ([env.users["vera"]["id"]], ["no-such-user"], []):  # viewer, unknown, empty
            r = await env.admin.put(url, json={"email": {"channel": "approvals-mail", "recipients": bad}})
            assert r.status_code == 400, (bad, r.text)
        await env.app.state.access.update_user(env.users["bob"]["id"], email="")
        r = await env.admin.put(url, json={"email": {"channel": "approvals-mail", "recipients": [env.users["bob"]["id"]]}})
        assert r.status_code == 400 and "no email" in r.text
        r = await env.admin.put(url, json={"email": {"channel": "approvals-mail", "recipients": [env.users["alice"]["id"]]},
                                           "approvers": {"users": [env.users["carol"]["id"]]}})
        assert r.status_code == 400 and "cannot approve" in r.text  # alice is not an allowed approver of this flow
        # an external address cannot be expressed at all (recipients are user ids)
        r = await env.admin.put(url, json={"email": {"channel": "approvals-mail", "recipients": ["x@evil.example"]}})
        assert r.status_code == 400
        # user email itself must be plain ASCII without look-alike characters
        r = await env.admin.put(f"/api/v2/users/{env.users['bob']['id']}", json={"email": "bob@corp.lоcal"})
        assert r.status_code == 400


@pytest.mark.asyncio
async def test_secret_canary_never_in_email(project, fake, smtp):
    from agentos.storage.models import RunRecord

    canary = "CANARY-SECRET-EMAIL-5f2-91c"
    async with running(project, fake) as env:
        await email_env(env, smtp)
        st = env.app.state.storage
        rid = "run_secret_mail"
        await st.runs.put(RunRecord(run_id=rid, mission_name="flow", flow_id=FLOW["id"], flow_version=1,
                                    status="waiting", trigger="manual"))
        sec = {"integrity": "untrusted", "confidentiality": "secret", "sources": ["trig"]}
        await st.events.append(rid, "node_started", {"node_id": "gate", "input_labels": {"body": sec, "*": sec}})
        await st.events.append(rid, "node_waiting", {"node_id": "gate", "prompt": "p", "arguments": {"body": canary},
                                                     "approves": {"sink_node": "send"}, "sink_args": {}})
        assert smtp.handler.messages
        raw = smtp.handler.messages[-1].msg.as_string()
        assert canary not in raw and "[secret, view in AgentOS]" in raw


@pytest.mark.asyncio
async def test_offline_mode_smtp_still_works_slack_refused_and_reminders_reuse_channels(project, fake, smtp,
                                                                                         monkeypatch):
    async with running(project, fake) as env:
        await email_env(env, smtp, slack=True)
        monkeypatch.setenv("AGENTOS_OFFLINE", "1")
        posts = len(env.fake.slack_posts)
        rid = await env.start_run({"text": "hello"})
        assert len(smtp.handler.messages) == 1  # SMTP to an allowlisted private host still works offline
        assert len(env.fake.slack_posts) == posts  # Slack (public endpoint) refused
        monkeypatch.delenv("AGENTOS_OFFLINE")
        # D11: the approval_waiting alert reminds on the same channels (email + Slack), same rules
        notify = env.app.state.notify
        notify.schedule_approval_check(time.time() - 1, rid, "gate")
        assert await notify.process_timers() == 1
        assert len(smtp.handler.messages) == 2 and len(env.fake.slack_posts) == posts + 1
        assert "Reminder" in parts(smtp.handler.messages[-1])[0]
        reqs = (await env.admin.get(f"/api/v2/flows/{FLOW['id']}/runs/{rid}/approval-requests")).json()["requests"]
        assert [r["sent_to"] for r in reqs] == [["ui", "email:1 user(s)"], ["ui", "slack:approvals", "email:1 user(s)"]]
        # one decision closes the whole request: both references (first email and reminder) stop working
        first, second = ref_of(smtp.handler.messages[0]), ref_of(smtp.handler.messages[1])
        ac, acsrf = await env.session("alice")
        r = await ac.post("/api/v2/approvals/email/decide", json={"ref": second, "decision": False},
                          headers={"X-AgentOS-CSRF": acsrf})
        assert r.status_code == 200, r.text
        r = await ac.post("/api/v2/approvals/email/open", json={"ref": first}, headers={"X-AgentOS-CSRF": acsrf})
        assert r.status_code == 404
        assert len(env.fake.slack_updates) == 1  # the reminder's Slack message was closed too
        await ac.aclose()
