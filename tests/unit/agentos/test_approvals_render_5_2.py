"""5.2 unit tests (MOCK, no app, no network): Slack v0 signature check and the approval renderers (Slack + email)."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest

from agentos.integrations.approvals.models import ApproverRule
from agentos.integrations.approvals.render import (
    CONFIDENTIAL_PLACEHOLDER,
    SECRET_PLACEHOLDER,
    ApprovalView,
    ArgView,
    build_view,
    email_parts,
    slack_decided,
    slack_message,
)
from agentos.integrations.approvals.slack_sig import SlackAuthError, sign, verify

SECRET = "unit-test-signing-secret"


def _headers(ts: str, sig: str) -> dict:
    return {"x-slack-request-timestamp": ts, "x-slack-signature": sig}


def test_signature_ok_and_every_failure_reason():
    now = 1_800_000_000
    body = b"payload=%7B%7D"
    ts = str(now)
    key = verify(SECRET, _headers(ts, sign(SECRET, ts, body)), body, now)
    assert len(key) == 64
    cases = [
        (_headers("", "v0=x"), "missing_headers"),
        (_headers("12a", sign(SECRET, ts, body)), "bad_timestamp"),
        (_headers(str(now - 301), sign(SECRET, str(now - 301), body)), "stale_timestamp"),
        (_headers(str(now + 301), sign(SECRET, str(now + 301), body)), "stale_timestamp"),
        (_headers(ts, "v1=" + "0" * 64), "bad_signature"),
        (_headers(ts, sign("other-secret", ts, body)), "bad_signature"),
        (_headers(ts, sign(SECRET, ts, body + b"x")), "bad_signature"),
    ]
    for headers, reason in cases:
        with pytest.raises(SlackAuthError) as e:
            verify(SECRET, headers, body, now)
        assert e.value.reason == reason
    with pytest.raises(SlackAuthError):
        verify("", _headers(ts, sign(SECRET, ts, body)), body, now)  # no secret configured


def test_approver_rule():
    assert ApproverRule().allows("u1", "approver")
    r = ApproverRule(users=["u2"], roles=["admin"])
    assert r.allows("u2", "approver") and r.allows("u9", "admin") and not r.allows("u1", "approver")


def _view(args, warnings=None) -> ApprovalView:
    return ApprovalView(flow_id="f", flow_name="<b>Flow</b> & co", flow_version=3, environment="production",
                        run_id="r", node_id="gate", action="send_email", prompt="Send?", ref="apr_" + "a" * 32,
                        version=9, expires_ts=time.time() + 60, args=args, warnings=warnings or [])


def test_slack_values_follow_labels():
    long = "x" * 900
    v = _view([ArgView("s", "SECRET-CANARY-1", "trusted", "secret", ["a"], {"a": 1}),
               ArgView("c", "CONF-CANARY-1", "trusted", "confidential", ["a"], {}),
               ArgView("u", long, "untrusted", "internal", ["trig"], {"trig": 2}),
               ArgView("t", "<b>trusted</b> & @channel", "trusted", "public", [], {})])
    msg = slack_message(v, allow_confidential=False)
    raw = json.dumps(msg)
    assert "SECRET-CANARY-1" not in raw and SECRET_PLACEHOLDER in raw
    assert "CONF-CANARY-1" not in raw and CONFIDENTIAL_PLACEHOLDER in raw
    assert "truncated; see full details in AgentOS" in raw and "x" * 501 not in raw
    t = next(b["text"]["text"] for b in msg["blocks"] if b["type"] == "section" and b["text"]["text"].startswith("*t*"))
    assert "&lt;b&gt;trusted&lt;/b&gt; &amp; @​channel" in t
    assert "provenance: trig#2" in raw
    shown = slack_message(v, allow_confidential=True)
    assert "CONF-CANARY-1" in json.dumps(shown) and "SECRET-CANARY-1" not in json.dumps(shown)


def test_email_html_is_escaped_and_has_no_remote_content():
    attack = '<img src="https://evil.example/p.png"><script>alert(1)</script><a href="https://evil">Approve</a>'
    v = _view([ArgView("body", attack, "untrusted", "internal", ["trig"], {}),
               ArgView("s", "SECRET-CANARY-2", "trusted", "secret", [], {})],
              warnings=[{"value": "a@corp.lоcal", "ascii_form": "a@corp.xn--lcal-5cd", "reasons": ["mixed scripts"]}])
    link = "https://agentos.example.test/approvals/r#REFVALUE"
    subject, text, html = email_parts(v, link, allow_confidential=False)
    assert "<img" not in html and "<script" not in html and 'href="https://evil' not in html
    assert "&lt;img src=" in html and "&lt;script&gt;" in html
    assert "SECRET-CANARY-2" not in html + text and SECRET_PLACEHOLDER in text
    assert html.count("<a ") == 1 and 'href="https://agentos.example.test/approvals/r#REFVALUE"' in html
    assert "look-alike" in text.lower() and "look-alike" in html.lower()
    assert "\n" not in subject and "replies are not read" in text
    assert "src=" not in html.replace("&lt;img src=", "")  # no remote images of our own either


# ---------------------------------------------------------------------------------------------- review of a send


def _review_view(tool: str = "send_email", status: str = "sent", blocked: tuple = ("mail",)) -> ApprovalView:
    """What dispatch builds from a parked run whose agent already sent something (MOCK events)."""
    waiting = {"node_id": "agent", "reason": "committed_sink_needs_review", "prompt": "Interrupted after a send.",
               "sinks": [{"node_id": "agent", "tool_name": tool, "status": status,
                          "args": {"to": "secops@corp.local", "body": "ARG-CANARY-1"}}],
               "blocked_steps": list(blocked), "args": {"body": "ARG-CANARY-2"}}
    return build_view([SimpleNamespace(seq=7, type="node_waiting", data=waiting)], flow_id="f", flow_name="Notify",
                      flow_version=1, environment="production", run_id="r", node_id="agent", ref="apr_" + "a" * 32,
                      expires_ts=time.time() + 60, sink_type="")


@pytest.mark.parametrize("status,words", [("sent", "send_email: sent"),
                                          ("may_have_been_sent", "send_email: may have been sent")])
def test_review_message_says_what_was_sent_and_never_shows_arguments(status, words):
    v = _review_view(status=status)
    for allow in (False, True):  # even a channel that may carry confidential values gets no arguments
        msg = slack_message(v, allow_confidential=allow)
        slack = json.dumps(msg)
        subject, text, html = email_parts(v, "https://agentos.example.test/approvals/r#REF", allow_confidential=allow)
        for out in (slack, text, html):
            assert words in out and "nothing is sent again" in out and "cannot be undone" in out
            assert "will stop the run: mail" in out
            assert "ARG-CANARY" not in out and "secops@corp.local" not in out
        assert "Review needed" in slack and "Review needed" in subject
        buttons = [e["text"]["text"] for b in msg["blocks"] if b["type"] == "actions" for e in b["elements"]]
        assert buttons == ["Accept and continue", "Stop the run"]


def test_review_message_escapes_a_hostile_tool_name():
    v = _review_view(tool="<!channel> <b>x</b>")
    assert "<!channel>" not in json.dumps(slack_message(v, allow_confidential=False))
    assert "<b>x</b>" not in email_parts(v, "https://agentos.example.test/r", allow_confidential=False)[2]


def test_decided_message_for_a_review_does_not_say_approved_or_rejected():
    kw = {"by": "alice", "channel": "slack", "ts": 1.0}
    assert "Accepted (nothing sent again)" in slack_decided("f", "agent", decision=True, review=True, **kw)["text"]
    assert "Run stopped" in slack_decided("f", "agent", decision=False, review=True, **kw)["text"]
    assert slack_decided("f", "gate", decision=True, **kw)["text"] == "Approved by alice"
