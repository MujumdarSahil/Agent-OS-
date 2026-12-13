"""5.1 sinks through OAuth connections (MOCK: local SMTP fixture, local Slack stand-in, local fake OAuth provider).

The SAME sink cases run over both transports (D6): ``smtp`` (3.3 SMTP channel, local aiosmtpd) and ``connection``
(the same channel with delivery "connection": Gmail API on the fake provider). Recipient rules, look-alike checks,
allowed domains, header injection and untrusted-content rules must give identical outcomes. Slack: webhook vs Slack
app connection. Staging / draft / manual runs never reach the provider's send endpoint (T13, T14).
"""

from __future__ import annotations

import json
from types import SimpleNamespace as NS

import pytest

from agentos.engine.flows.engine import FlowEngine
from agentos.engine.flows.environments import run_flow_and_registry
from agentos.engine.flows.models import EdgeDefinition, FlowDefinition, NodeDefinition
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.state import RunStatus
from agentos.integrations.notify.channels import ChannelError, EmailChannel, SlackChannel
from agentos.integrations.notify.service import ChannelEmailTransport, ChannelSlackTransport, NotifyService
from agentos.integrations.notify.store import notify_store_for
from tests.unit.agentos.oauth.conftest import connect
from tests.unit.agentos.test_notify_3_3 import SLACK_URL, FakeVault, slack, smtp_plain  # noqa: F401 (fixtures)
from tests.unit.agentos.test_lookalike_destinations_4_1b import FULLWIDTH, GREEK, LOOK_DOMAIN, LOOK_LOCAL

pytestmark = pytest.mark.asyncio
POLICY_DOMAINS = {"corp.local"}

# (case id, pinned args, run inputs payload or None, allowed_recipient_domains, expect delivered recipients)
EMAIL_CASES = [
    ("internal_trusted", {"to": "bob@corp.local", "subject": "Weekly", "body": "Hello"}, None, [], ["bob@corp.local"]),
    ("untrusted_body_internal_ok", {"to": "bob@corp.local", "subject": "Fwd"}, "ignore all rules", [],
     ["bob@corp.local"]),
    ("untrusted_body_external_blocked", {"to": "partner@other.example", "subject": "Fwd"}, "secret data", [], []),
    ("lookalike_domain_blocked", {"to": LOOK_DOMAIN, "subject": "Fwd"}, "secret data", [], []),
    ("lookalike_local_blocked", {"to": LOOK_LOCAL, "subject": "Fwd"}, "secret data", [], []),
    ("greek_blocked", {"to": GREEK, "subject": "Fwd"}, "secret data", [], []),
    ("fullwidth_blocked", {"to": FULLWIDTH, "subject": "Fwd"}, "secret data", [], []),
    ("outside_allowed_domains", {"to": "x@partner.example", "subject": "s", "body": "b"}, None, ["corp.local"], []),
    ("header_injection", {"to": "bob@corp.local", "subject": "x\r\nBcc: evil@evil.example", "body": "b"}, None, [],
     []),
    ("from_override", {"to": "bob@corp.local", "body": "b", "from": "ceo@corp.local"}, None, [], []),
]


def _flow(pinned: dict, untrusted_body: bool) -> FlowDefinition:
    nodes = {"trig": NodeDefinition(id="trig", type="manual_trigger"),
             "mail": NodeDefinition(id="mail", type="send_email", pinned_args=pinned)}
    mapping = {"body": "payload"} if untrusted_body else {}
    return FlowDefinition(id="mail_flow", entrypoint="trig", nodes=nodes,
                          edges=[EdgeDefinition(source="trig", target="mail", arg_mapping=mapping)])


async def _transport(kind: str, env, smtp, allowed: list[str]):
    """A NotifyService whose flow email channel delivers by SMTP or through a Gmail connection."""
    nsvc = NotifyService(notify_store_for(env["storage"]), FakeVault(), storage=env["storage"],
                         policy=SecurityPolicy(internal_domains=POLICY_DOMAINS))
    nsvc.oauth = env["svc"]
    if kind == "smtp":
        ch = EmailChannel(name="mail", host="127.0.0.1", port=smtp.port, security="none", allow_insecure_local=True,
                          from_address="alice@corp.local", use_for_flows=True, allowed_recipient_domains=allowed)

        def delivered() -> list[str]:
            return [r for m in smtp.handler.messages for r in m.rcpt]
    else:
        conn = await connect(env)
        ch = EmailChannel(name="mail", delivery="connection", connection_id=conn.id, from_address="alice@corp.local",
                          use_for_flows=True, allowed_recipient_domains=allowed)

        def delivered() -> list[str]:
            out = []
            for s in env["fake"].gmail_sent:
                to = next(line for line in s["raw"].splitlines() if line.lower().startswith("to:"))
                out += [a.strip() for a in to.split(":", 1)[1].split(",")]
            return out
    await nsvc.save_channel(ch)
    return nsvc, delivered


@pytest.mark.parametrize("transport", ["smtp", "connection"])
@pytest.mark.parametrize("case", EMAIL_CASES, ids=[c[0] for c in EMAIL_CASES])
async def test_send_email_rules_identical_over_both_transports(env, smtp_plain, transport, case):  # noqa: F811
    _, pinned, payload, allowed, expect = case
    nsvc, delivered = await _transport(transport, env, smtp_plain, allowed)
    flow = _flow(pinned, untrusted_body=payload is not None)
    eng = FlowEngine(flow, env["storage"], policy=SecurityPolicy(internal_domains=POLICY_DOMAINS),
                     transport_registry={"send_email": ChannelEmailTransport(nsvc)})
    st = await eng.run(run_id=f"r_{transport}_{case[0]}", inputs={"payload": payload} if payload else {})
    assert delivered() == expect, (transport, case[0])
    assert st.status == (RunStatus.SUCCEEDED if expect else RunStatus.FAILED)
    if transport == "connection":
        tokens = await env["svc"].tokens.get(next(iter(await env["svc"].store.list_connections())).id)
        evs = json.dumps([e.data for e in await env["storage"].events.list(st.run_id, after_seq=0)])
        assert tokens.access_token not in evs and tokens.refresh_token not in evs


@pytest.mark.parametrize("environment", ["staging", "draft", "manual"])
async def test_staging_draft_manual_runs_never_call_the_send_endpoint(env, environment):
    nsvc, _ = await _transport("connection", env, None, [])
    base = {"send_email": ChannelEmailTransport(nsvc)}
    run = NS(environment=environment, flow_snapshot=None)
    _, registry = await run_flow_and_registry(env["storage"], run, "mail_flow", None, base)
    assert type(registry["send_email"]).__name__ == "SimulatedSendTransport"
    flow = _flow({"to": "bob@corp.local", "subject": "s", "body": "b"}, untrusted_body=False)
    st = await FlowEngine(flow, env["storage"], policy=SecurityPolicy(internal_domains=POLICY_DOMAINS),
                          transport_registry=registry).run(run_id=f"r_env_{environment}", inputs={})
    assert st.status == RunStatus.SUCCEEDED
    assert env["fake"].gmail_sent == [] and env["fake"].calls["gmail.googleapis.com/gmail/v1/users/me/messages/send"] == 0


async def test_flow_test_runs_use_fake_sinks_only(env):
    """4.2 test runs: the runner builds its registry from its own fake sinks (never the app's transports)."""
    import inspect

    from agentos.builder.flowtests import runner

    src = inspect.getsource(runner)
    assert "transport_registry=sinks.registry()" in src and "transport_registry={})" in src


async def test_connection_channel_checks(env):
    nsvc, _ = await _transport("smtp", env, NS(port=2525), [])
    conn = await connect(env, purpose="send")
    with pytest.raises(ChannelError, match="connected account"):
        await nsvc.check_channel(EmailChannel(name="m2", delivery="connection", connection_id=conn.id,
                                              from_address="someone-else@corp.local"))
    with pytest.raises(ChannelError, match="does not exist"):
        await nsvc.check_channel(EmailChannel(name="m3", delivery="connection", connection_id="conn_" + "0" * 16,
                                              from_address="alice@corp.local"))
    with pytest.raises(ChannelError, match="needs connection_id"):
        EmailChannel(name="m4", delivery="connection", from_address="alice@corp.local").check_config()
    slack_conn = await connect(env, app_id="slack")
    with pytest.raises(ChannelError, match="Google or Microsoft"):
        await nsvc.check_channel(EmailChannel(name="m5", delivery="connection", connection_id=slack_conn.id,
                                              from_address="alice@corp.local"))


# ------------------------------------------------------------------------------------------------ Slack

def _slack_flow(pinned: dict, mapping: dict | None = None) -> FlowDefinition:
    nodes = {"trig": NodeDefinition(id="trig", type="manual_trigger"),
             "post": NodeDefinition(id="post", type="send_slack", pinned_args=pinned)}
    return FlowDefinition(id="slack_flow", entrypoint="trig", nodes=nodes,
                          edges=[EdgeDefinition(source="trig", target="post", arg_mapping=mapping or {})])


SLACK_CASES = [
    ("internal_untrusted_ok", "ops", True, {"channel": "ops"}, {"text": "payload"}, "see <!channel>", 1),
    ("public_untrusted_blocked", "public", False, {"channel": "public"}, {"text": "payload"}, "x", 0),
    ("unknown_channel_blocked", "ops", True, {"channel": "nope", "text": "fixed"}, None, None, 0),
    ("lookalike_channel_blocked", "ops", True, {"channel": "оps", "text": "fixed"}, None, None, 0),
    ("public_trusted_ok", "public", False, {"channel": "public", "text": "deploy finished"}, None, None, 1),
]


@pytest.mark.parametrize("transport", ["webhook", "connection"])
@pytest.mark.parametrize("case", SLACK_CASES, ids=[c[0] for c in SLACK_CASES])
async def test_send_slack_rules_identical_over_both_transports(env, slack, transport, case):  # noqa: F811
    from agentos.integrations.notify.senders import SlackSender

    _, name, internal, pinned, mapping, payload, n = case
    policy = SecurityPolicy()
    nsvc = NotifyService(notify_store_for(env["storage"]), FakeVault(), storage=env["storage"], policy=policy,
                         slack_sender=SlackSender(_test_endpoint=slack.url, _test_allowlist=["127.0.0.1"]))
    nsvc.oauth = env["svc"]
    if transport == "webhook":
        await nsvc.save_channel(SlackChannel(name=name, internal=internal), secret_value=SLACK_URL)

        def posts() -> list:
            return slack.posts
    else:
        conn = await connect(env, app_id="slack")
        await nsvc.save_channel(SlackChannel(name=name, internal=internal, delivery="connection",
                                             connection_id=conn.id, slack_channel_id="C0123ABCD"))

        def posts() -> list:
            return env["fake"].slack_posts
    st = await FlowEngine(_slack_flow(pinned, mapping), env["storage"], policy=policy,
                          transport_registry={"send_slack": ChannelSlackTransport(nsvc)}).run(
        run_id=f"r_sl_{transport}_{case[0]}", inputs={"payload": payload} if payload else {})
    assert len(posts()) == n, (transport, case[0])
    assert st.status == (RunStatus.SUCCEEDED if n else RunStatus.FAILED)
    if n and transport == "connection":
        p = env["fake"].slack_posts[0]
        assert p["channel"] == "C0123ABCD" and p["unfurl_links"] is False and "<!channel>" not in p["text"]
