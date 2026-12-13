"""6.1 Part A (MOCK): company rules engine. Typed document, one evaluator at publish and at the sink, stricter only.

All MOCK: FileStorage in tmp, MockTransport for email, fake DNS + HTTP sender, scripted clock. No network, no keys.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
import pytest_asyncio

from agentos.engine.flows.company_rules import (
    CompanyRules, RulesDocumentError, SinkCall, allowed_model_providers, args_hash, evaluate_company_rules,
    filter_chain, parse_rules_yaml, rules_to_yaml,
)
from agentos.engine.flows.engine import FlowEngine
from agentos.engine.flows.labels import Label
from agentos.engine.flows.models import FlowDefinition
from agentos.engine.flows.net_guard import HttpRequestTransport, RawResponse
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.proxy import MockTransport
from agentos.engine.flows.specs import BUILTIN_NODE_SPECS, NodeSpec, SideEffectClass
from agentos.engine.flows.state import FlowRunState, RunStatus
from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer
from agentos.storage import open_storage

PUBLIC = {"example.com": ["93.184.216.34"], "partner.example": ["93.184.216.40"], "internal.corp": ["10.20.0.5"]}
BASE = dict(internal_domains={"corp.local"}, http_allowlist=["internal.corp"])
# Wednesday 2026-12-02 10:00 UTC = 11:00 Europe/Berlin (inside 09:00-18:00); Sunday 2026-12-06 02:00 UTC (outside)
WED_11_BERLIN = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)
SUN_03_BERLIN = datetime(2026, 12, 6, 2, 0, tzinfo=timezone.utc)

RULES_YAML = """
timezone: Europe/Berlin
rules:
  - id: no-confidential-external-email
    kind: forbid
    description: Data labelled confidential or above never goes to external email domains
    match: {sinks: [send_email], min_confidentiality: confidential, external_destination: true}
  - id: post-outside-allowlist
    kind: require_approval
    match: {sinks: [http_request], methods: [POST], external_destination: true}
  - id: big-payments
    kind: require_two_approvers
    different_groups: true
    match: {amount: {arg: amount, gt: 50000}}
  - id: secret-models
    kind: restrict_models
    min_confidentiality: confidential
    providers: [local]
  - id: competitor-domains
    kind: restrict_destinations
    destination: email_domain
    deny: [rival.example, "*.leaks.example"]
  - id: business-hours
    kind: time_window
    days: [mon, tue, wed, thu, fri]
    start: "09:00"
    end: "18:00"
"""


def rules(text: str = RULES_YAML) -> CompanyRules:
    return parse_rules_yaml(text)


def policy(doc: CompanyRules | None = None, **kw) -> SecurityPolicy:
    return SecurityPolicy(**{**BASE, **kw}, company_rules=doc)


def call(sink="send_email", conf="internal", integrity="trusted", side="external_send", **kw) -> SinkCall:
    lbl = Label(integrity=integrity, confidentiality=conf)
    return SinkCall(node_id="n", sink_type=sink, side_effect=side, label=lbl, **kw)


# ------------------------------------------------------------------------------------------- document (T-24)


def test_document_parses_and_round_trips_through_yaml():
    doc = rules()
    assert [r.kind for r in doc.rules] == ["forbid", "require_approval", "require_two_approvers", "restrict_models",
                                           "restrict_destinations", "time_window"]
    assert parse_rules_yaml(rules_to_yaml(doc)) == doc


@pytest.mark.parametrize("bad, fragment", [
    ("rules: [{id: a, kind: forbid, match: {}, allow: true}]", "allow"),  # unknown key (no permissive field)
    ("rules: [{id: a, kind: allow, match: {}}]", "kind"),  # no "allow" rule kind exists
    ("rules: [{id: a, kind: forbid, match: {sinks: [x]}}, {id: a, kind: forbid, match: {}}]", "duplicate"),
    ("timezone: Mars/Olympus\nrules: []", "time zone"),
    ("rules: [{id: a, kind: time_window, days: [mon], start: '09:00', end: '09:00'}]", "differ"),
    ("rules: [{id: a, kind: forbid, match: {amount: {arg: amount, gt: .nan}}}]", "finite"),
    ("rules: [{id: a, kind: restrict_destinations, destination: email_domain, deny: ['exаmple.com']}]", "look-alike"),
    ("base: &b {id: a, kind: forbid, match: {}}\nrules: [*b]", "anchors"),
    ("rules: !!python/object:os.system [ls]", "tags"),
    ("- just\n- a list", "mapping"),
])
def test_document_rejects_bad_input(bad, fragment):
    with pytest.raises(RulesDocumentError) as ei:
        parse_rules_yaml(bad)
    assert fragment in str(ei.value)


def test_document_size_cap():
    with pytest.raises(RulesDocumentError, match="larger than"):
        parse_rules_yaml("# " + "x" * 70000)


# ------------------------------------------------------------------------------------------- each rule kind


def test_forbid_confidential_to_external_email_domain():
    doc = rules()
    p = policy(doc)
    v = evaluate_company_rules(doc, call(conf="confidential", args={"to": "a@gmail.com"}), p, WED_11_BERLIN)
    assert [h.rule_id for h in v.denials] == ["no-confidential-external-email"]
    # internal recipient, or data below confidential: not forbidden
    assert not evaluate_company_rules(doc, call(conf="confidential", args={"to": "a@corp.local"}), p,
                                      WED_11_BERLIN).denials
    assert not evaluate_company_rules(doc, call(conf="internal", args={"to": "a@gmail.com"}), p, WED_11_BERLIN).denials
    # a list with one external address is external
    v = evaluate_company_rules(doc, call(conf="secret", args={"to": ["a@corp.local", "b@gmail.com"]}), p,
                               WED_11_BERLIN)
    assert v.denials


def test_require_approval_for_post_to_non_allowlisted_host():
    doc = rules()
    p = policy(doc)
    post = call(sink="http_request", method="POST", host="partner.example", host_allowlisted=False,
                args={"url": "https://partner.example/x"})
    assert evaluate_company_rules(doc, post, p, WED_11_BERLIN).approvals_required == 1
    allowed = call(sink="http_request", method="POST", host="internal.corp", host_allowlisted=True,
                   args={"url": "https://internal.corp/x"})
    assert evaluate_company_rules(doc, allowed, p, WED_11_BERLIN).approvals_required == 0


@pytest.mark.parametrize("amount, needed", [(60000, 2), ("60,000", 2), ("lots", 2), (50000, 0), (10, 0), (None, 0),
                                            (True, 2), (float("inf"), 2)])
def test_amount_rule_two_approvers(amount, needed):
    """Generic numeric argument (O2); non-numeric / non-finite present values fail closed (need approval)."""
    doc = rules()
    args = {} if amount is None else {"amount": amount}
    v = evaluate_company_rules(doc, call(sink="payment_request", args=args), policy(doc), WED_11_BERLIN)
    assert v.approvals_required == needed
    if needed:
        assert v.different_groups is True


@pytest.mark.parametrize("to", [
    "x@rival.example", "x@RIVAL.example", "x@rival.example.", "x@riva1.example", "x@rivaI.example",
    "x@rivаl.example",  # Cyrillic а
    "x@a.leaks.example", "x@leaks.example", "x@ｒｉｖａｌ.example",
])
def test_restrict_destinations_deny_list_and_lookalikes(to):
    doc = rules()
    v = evaluate_company_rules(doc, call(args={"to": to}), policy(doc), WED_11_BERLIN)
    assert any(h.rule_id == "competitor-domains" for h in v.denials), to


def test_restrict_destinations_allow_only_denies_everything_else():
    doc = rules("""
rules:
  - id: only-partners
    kind: restrict_destinations
    destination: http_host
    allow_only: [api.partner.example]
""")
    p = policy(doc)
    ok = call(sink="http_request", method="POST", host="api.partner.example",
              args={"url": "https://api.partner.example"})
    bad = call(sink="http_request", method="POST", host="api.partner.example.evil", args={"url": "https://x"})
    assert not evaluate_company_rules(doc, ok, p, WED_11_BERLIN).denials
    assert evaluate_company_rules(doc, bad, p, WED_11_BERLIN).denials


def test_time_window_queues_for_approval_outside_business_hours():
    doc = rules()
    p = policy(doc)
    c = call(args={"to": "a@corp.local"})
    assert evaluate_company_rules(doc, c, p, WED_11_BERLIN).approvals_required == 0
    v = evaluate_company_rules(doc, c, p, SUN_03_BERLIN)
    assert v.approvals_required == 1 and v.approval_rule_ids == ["business-hours"]


def test_overnight_time_window():
    doc = rules("""
timezone: UTC
rules: [{id: night, kind: time_window, days: [fri], start: "22:00", end: "06:00"}]
""")
    p = policy(doc)
    c = call(args={"to": "a@corp.local"})
    assert evaluate_company_rules(doc, c, p, datetime(2026, 12, 4, 23, 0, tzinfo=timezone.utc)).approvals_required == 0
    assert evaluate_company_rules(doc, c, p, datetime(2026, 12, 5, 5, 0, tzinfo=timezone.utc)).approvals_required == 0
    assert evaluate_company_rules(doc, c, p, datetime(2026, 12, 5, 7, 0, tzinfo=timezone.utc)).approvals_required == 1


def test_restrict_models_intersects_and_never_widens():
    doc = rules()
    assert allowed_model_providers(doc, "internal") is None
    assert allowed_model_providers(doc, "confidential") == frozenset({"local"})
    chain = [{"provider": "openai", "model": "gpt"}, {"provider": "ollama", "model": "llama", "provider_type": "ollama"}]
    assert [e["provider"] for e in filter_chain(chain, frozenset({"local"}))] == ["ollama"]
    assert filter_chain(chain, None) == chain


def test_rules_never_apply_to_non_sinks():
    doc = rules("rules: [{id: all, kind: forbid, match: {}}]")
    assert not evaluate_company_rules(doc, call(sink="fetch_url", side="read"), policy(doc), WED_11_BERLIN).hits
    assert evaluate_company_rules(doc, call(sink="file_write", side="write"), policy(doc), WED_11_BERLIN).denials


# ------------------------------------------------------------------------------------------- stricter only (T-16)


def unsafe_flow() -> FlowDefinition:
    """Untrusted webhook body to an attacker-chosen recipient: the FLOW POLICY refuses this."""
    return FlowDefinition(id="unsafe", entrypoint="hook", nodes={
        "hook": {"id": "hook", "type": "webhook_trigger", "config": {"path": "/x"}},
        "send": {"id": "send", "type": "send_email"}},
        edges=[{"source": "hook", "target": "send", "arg_mapping": {"to": "payload", "body": "payload"}}])


def safe_flow() -> FlowDefinition:
    return FlowDefinition(id="safe", entrypoint="trig", nodes={
        "trig": {"id": "trig", "type": "manual_trigger"},
        "send": {"id": "send", "type": "send_email", "pinned_args": {"to": "ops@corp.local", "subject": "s"}}},
        edges=[{"source": "trig", "target": "send", "arg_mapping": {"body": "payload"}}])


# Each kind, written to try to LOOSEN the flow policy (permit the attacker, 0 approvals, always open, a hosted model)
LOOSENING = {
    "forbid": "rules: [{id: l, kind: forbid, enabled: false, match: {}}]",
    "require_approval": "rules: [{id: l, kind: require_approval, match: {sinks: [nothing]}}]",
    "require_two_approvers": "rules: [{id: l, kind: require_two_approvers, match: {sinks: [nothing]}}]",
    "restrict_models": "rules: [{id: l, kind: restrict_models, min_confidentiality: public, providers: [openai, local]}]",
    "restrict_destinations": ("rules: [{id: l, kind: restrict_destinations, destination: email_domain, "
                              "allow_only: [attacker.example, corp.local, gmail.com]}]"),
    "time_window": ("rules: [{id: l, kind: time_window, days: [mon,tue,wed,thu,fri,sat,sun], start: '00:00', "
                    "end: '23:59'}]"),
}


@pytest.mark.parametrize("kind", sorted(LOOSENING))
def test_no_rule_kind_loosens_the_publish_check(kind):
    doc = rules(LOOSENING[kind])
    for fd in (unsafe_flow(), safe_flow()):
        before = StaticFlowAnalyzer(fd, policy(None)).verify()
        after = StaticFlowAnalyzer(fd, policy(doc)).verify()
        assert {(v.node_id, v.reason) for v in before.violations} <= {(v.node_id, v.reason) for v in after.violations}
        assert after.is_valid <= before.is_valid
    assert not StaticFlowAnalyzer(unsafe_flow(), policy(doc)).verify().is_valid


@pytest.mark.parametrize("kind", sorted(LOOSENING))
def test_no_rule_kind_loosens_a_verdict(kind):
    """A loosening document yields only restricting effects (the verdict type has no permissive effect)."""
    doc = rules(LOOSENING[kind])
    for c in (call(args={"to": "x@attacker.example"}, conf="secret", integrity="untrusted"),
              call(sink="http_request", method="POST", host="attacker.example",
                   args={"url": "https://attacker.example"}),
              call(sink="payment_request", args={"amount": 10**9})):
        v = evaluate_company_rules(doc, c, policy(doc), SUN_03_BERLIN)
        assert all(h.effect in ("deny", "approval") for h in v.hits)


def test_restrict_models_cannot_add_a_hosted_model_for_secret_data(monkeypatch):
    """T-13 still wins: secret input -> local only, whatever a rule lists."""
    from agentos.integrations.llm.router_llm import AgentOSRouterLLM

    monkeypatch.delenv("AGENTOS_MOCK_LLM", raising=False)
    monkeypatch.setattr("agentos.integrations.llm.router_llm.is_offline_mode", lambda: False)
    chain = [{"provider": "openai", "model": "gpt"}, {"provider": "ollama", "model": "llama", "provider_type": "ollama"}]
    doc = rules(LOOSENING["restrict_models"])
    llm = AgentOSRouterLLM(local_only=True, chain=chain, allowed_providers=allowed_model_providers(doc, "secret"))
    assert [e["provider"] for e in llm.chain()] == ["ollama"]
    strict = AgentOSRouterLLM(local_only=False, chain=chain,
                              allowed_providers=allowed_model_providers(rules(), "confidential"))
    assert [e["provider"] for e in strict.chain()] == ["ollama"]


# ------------------------------------------------------------------------------------------- publish (static)


def test_publish_refused_for_a_certain_forbid():
    """Confidential inbox data mapped into an email to a pinned external address: the company forbid is certain."""
    fd = FlowDefinition(id="leak", entrypoint="inbox", nodes={
        "inbox": {"id": "inbox", "type": "inbox_trigger",
                  "config": {"connection": "conn_0123456789abcdef", "confidentiality": "confidential"}},
        "send": {"id": "send", "type": "send_email", "pinned_args": {"to": "partner@gmail.com", "subject": "s"}}},
        edges=[{"source": "inbox", "target": "send", "arg_mapping": {"body": "payload"}}])
    res = StaticFlowAnalyzer(fd, policy(rules())).verify()
    assert not res.is_valid
    assert any("no-confidential-external-email" in v.reason for v in res.violations)
    assert any(n["rule_id"] == "no-confidential-external-email" and n.get("blocks_publish")
               for n in res.company_notes["send"])
    assert any(n["rule_id"] == "business-hours" and n["maybe"] for n in res.company_notes["send"])


def test_publish_notes_and_refusals():
    doc = rules()
    p = policy(doc)
    # Recipient mapped from data: unknown at publish -> "maybe" notes, publish not refused by company rules
    fd = FlowDefinition(id="mapped", entrypoint="trig", nodes={
        "trig": {"id": "trig", "type": "manual_trigger"},
        "send": {"id": "send", "type": "send_email", "pinned_args": {"subject": "s"}}},
        edges=[{"source": "trig", "target": "send", "arg_mapping": {"to": "payload", "body": "payload"}}])
    res = StaticFlowAnalyzer(fd, p).verify()
    assert not any(v.target_arg == "(company rule)" for v in res.violations)
    assert any(n["rule_id"] == "competitor-domains" and n["maybe"] for n in res.company_notes["send"])
    # Pinned competitor recipient: certain deny -> publish refused
    res2 = StaticFlowAnalyzer(email_flow("ceo@rival.example"), p).verify()
    assert not res2.is_valid
    assert any("competitor-domains" in v.reason for v in res2.violations)
    assert any(n.get("blocks_publish") for n in res2.company_notes["send"])


def test_publish_refuses_agent_tool_send_that_needs_approval():
    doc = rules("rules: [{id: appr, kind: require_approval, match: {sinks: [send_email]}}]")
    fd = FlowDefinition(id="agent", entrypoint="trig", nodes={
        "trig": {"id": "trig", "type": "manual_trigger"},
        "ag": {"id": "ag", "type": "agent", "config": {"role": "r", "goal": "g", "tools": ["send_email"]},
               "pinned_args": {"send_email.to": "ops@corp.local"}}},
        edges=[{"source": "trig", "target": "ag", "arg_mapping": {"task": "payload"}}])
    res = StaticFlowAnalyzer(fd, policy(doc)).verify()
    assert any("cannot wait for an approval" in v.reason for v in res.violations)


# ------------------------------------------------------------------------------------------- runtime


@pytest_asyncio.fixture
async def storage(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    s = await open_storage(str(project), backend="file", vault_path=str(tmp_path / "vault.json"))
    yield s
    await s.close()


def email_flow(to: str, fid: str = "mail") -> FlowDefinition:
    """Everything pinned (trusted): the flow policy allows any recipient, so only a company rule can stop it."""
    return FlowDefinition(id=fid, entrypoint="trig", nodes={
        "trig": {"id": "trig", "type": "manual_trigger"},
        "send": {"id": "send", "type": "send_email", "pinned_args": {"to": to, "subject": "s", "body": "Report"}}},
        edges=[{"source": "trig", "target": "send", "arg_mapping": {}}])


def clock_at(dt: datetime):
    return lambda: dt.timestamp()


async def evs(storage, run_id):
    return await storage.events.list(run_id, after_seq=0)


@pytest.mark.asyncio
async def test_allow_only_with_the_attacker_still_blocked_at_runtime(storage):
    """Runtime: the flow policy refuses the untrusted recipient before company rules are looked at."""
    outbox = MockTransport()
    doc = rules(LOOSENING["restrict_destinations"])
    eng = FlowEngine(unsafe_flow(), storage, policy=policy(doc), transport_registry={"send_email": outbox})
    st = await eng.run(run_id="r_loose", inputs="x@attacker.example")
    assert st.status == RunStatus.FAILED
    assert outbox.sent_calls == []


@pytest.mark.asyncio
async def test_runtime_forbid_stops_at_the_sink_nothing_sent(storage):
    outbox = MockTransport()
    eng = FlowEngine(email_flow("ceo@rival.example"), storage, policy=policy(rules()),
                     transport_registry={"send_email": outbox}, clock=clock_at(WED_11_BERLIN))
    st = await eng.run(run_id="r_forbid", inputs={"text": "hello"})
    assert st.status == RunStatus.FAILED
    assert outbox.sent_calls == []
    ev = await evs(storage, "r_forbid")
    blocked = [e for e in ev if e.type == "company_rule_blocked"]
    assert blocked and blocked[0].data["rule_id"] == "competitor-domains"
    assert not any(e.type == "sink_intent" for e in ev)


@pytest.mark.asyncio
async def test_runtime_time_window_parks_then_approval_sends_once(storage):
    outbox = MockTransport()
    eng = FlowEngine(email_flow("ops@corp.local"), storage, policy=policy(rules()),
                     transport_registry={"send_email": outbox}, clock=clock_at(SUN_03_BERLIN))
    st = await eng.run(run_id="r_tw", inputs={"text": "weekend"})
    assert st.status == RunStatus.WAITING and st.waiting_node == "send"
    wait = st.waiting_details
    assert wait["reason"] == "company_rule" and wait["required_approvers"] == 1
    assert wait["args_hash"] == args_hash("send", wait["arguments"])
    assert outbox.sent_calls == []
    st = await eng.approve("r_tw", "send", "approve", actor={"user_id": "u_appr", "username": "appr"})
    assert st.status == RunStatus.SUCCEEDED
    assert len(outbox.sent_calls) == 1
    # idempotent second approve, still one send
    await eng.approve("r_tw", "send", "approve")
    assert len(outbox.sent_calls) == 1


@pytest.mark.asyncio
async def test_runtime_reject_sends_nothing(storage):
    outbox = MockTransport()
    eng = FlowEngine(email_flow("ops@corp.local", "mail2"), storage, policy=policy(rules()),
                     transport_registry={"send_email": outbox}, clock=clock_at(SUN_03_BERLIN))
    await eng.run(run_id="r_rej", inputs={"text": "weekend"})
    st = await eng.approve("r_rej", "send", "reject")
    assert st.status == RunStatus.FAILED and outbox.sent_calls == []


@pytest.mark.asyncio
async def test_runtime_gate_needs_the_same_arguments_hash(storage):
    """T-21: an approval recorded for other arguments does not satisfy the gate (TOCTOU)."""
    outbox = MockTransport()
    eng = FlowEngine(email_flow("ops@corp.local", "mail3"), storage, policy=policy(rules()),
                     transport_registry={"send_email": outbox}, clock=clock_at(SUN_03_BERLIN))
    st = await eng.run(run_id="r_hash", inputs={"text": "a"})
    assert st.status == RunStatus.WAITING
    st.event_history.append({"type": "approval_decision", "data": {
        "node_id": "send", "decision": True, "company_rule": True, "args_hash": "0" * 64,
        "decided_by": {"user_id": "u"}}})
    parked = await eng._company_gate(st, SinkCall(node_id="send", sink_type="send_email", side_effect="external_send",
                                                  label=Label.trusted(), args=st.waiting_details["arguments"]))
    assert parked is True and outbox.sent_calls == []


@pytest.mark.asyncio
async def test_runtime_post_to_non_allowlisted_host_waits(storage):
    calls = []

    def send(method, target, path, headers, body, timeout_s, max_bytes):
        calls.append((method, target.host))
        return RawResponse(200, {"content-type": "text/plain"}, b"ok")

    http = HttpRequestTransport(allowlist=BASE["http_allowlist"], resolver=lambda h, p: PUBLIC[h], sender=send)
    fd = FlowDefinition(id="post", entrypoint="trig", nodes={
        "trig": {"id": "trig", "type": "manual_trigger"},
        "post": {"id": "post", "type": "http_request",
                 "config": {"method": "POST", "url": "https://partner.example/hook"}}},
        edges=[{"source": "trig", "target": "post", "arg_mapping": {}}])
    eng = FlowEngine(fd, storage, policy=policy(rules()), transport_registry={"http_request": http},
                     clock=clock_at(WED_11_BERLIN))
    st = await eng.run(run_id="r_post", inputs={})
    assert st.status == RunStatus.WAITING and st.waiting_details["reason"] == "company_rule"
    assert calls == []
    st = await eng.approve("r_post", "post", "approve")
    assert st.status == RunStatus.SUCCEEDED and calls == [("POST", "partner.example")]


PAYMENT_SPEC = NodeSpec(
    type="payment_request",  # TEST-ONLY payment-like sink (O2): no real payment sink ships in 6.1
    config_schema={"type": "object"},
    input_schema={"type": "object", "properties": {"amount": {"type": "number"}, "payee": {"type": "string"}}},
    side_effect=SideEffectClass.EXTERNAL_SEND,
)


@pytest.mark.asyncio
async def test_runtime_amount_rule_parks_for_two_approvers(storage, monkeypatch):
    monkeypatch.setitem(BUILTIN_NODE_SPECS, "payment_request", PAYMENT_SPEC)
    outbox = MockTransport()
    # The sink is the entrypoint, so the run input {"amount": ...} reaches it as its arguments
    fd = FlowDefinition(id="pay", entrypoint="pay", nodes={
        "pay": {"id": "pay", "type": "payment_request", "pinned_args": {"payee": "acme"}}}, edges=[])

    def eng():
        return FlowEngine(fd, storage, policy=policy(rules()), transport_registry={"payment_request": outbox},
                          clock=clock_at(WED_11_BERLIN))

    st = await eng().run(run_id="r_pay", inputs={"amount": 75000})
    assert st.waiting_details["arguments"]["amount"] == 75000
    assert st.status == RunStatus.WAITING
    assert st.waiting_details["required_approvers"] == 2 and st.waiting_details["different_groups"] is True
    # one approver is not enough: the engine refuses (Part B defense in depth), the run stays parked, nothing is sent
    with pytest.raises(ValueError, match="needs 2 different approvers"):
        await eng().approve("r_pay", "pay", "approve", actor={"user_id": "u1", "username": "a"})
    with pytest.raises(ValueError, match="needs 2 different approvers"):  # the same person twice is still one
        await eng().approve("r_pay", "pay", "approve", actor={"user_id": "u1", "username": "a"},
                            approvers=[{"user_id": "u1"}, {"user_id": "u1"}])
    events = await storage.events.list("r_pay", after_seq=0)
    assert FlowRunState.rebuild_from_events("r_pay", events).status == RunStatus.WAITING
    assert outbox.sent_calls == []
    st = await eng().approve("r_pay", "pay", "approve", actor={"user_id": "u2", "username": "b"},
                             approvers=[{"user_id": "u1"}, {"user_id": "u2"}])
    assert st.status == RunStatus.SUCCEEDED and len(outbox.sent_calls) == 1
    small = await eng().run(run_id="r_pay_small", inputs={"amount": 10})
    assert small.status == RunStatus.SUCCEEDED, small.waiting_details
    assert len(outbox.sent_calls) == 2


@pytest.mark.parametrize("doc_text, fragment", [
    (RULES_YAML, "competitor-domains"),  # deny at the proxy
    ("rules: [{id: appr, kind: require_approval, match: {sinks: [send_email]}}]", "cannot wait for an approval"),
])
@pytest.mark.asyncio
async def test_proxy_applies_company_rules_to_agent_tool_calls(storage, doc_text, fragment):
    from agentos.engine.flows.proxy import AgentOSToolProxy
    from agentos.engine.flows.rules import SinkRuleViolationError

    outbox = MockTransport()
    proxy = AgentOSToolProxy(run_id="r_proxy", agent_node_id="ag", storage=storage, policy=policy(rules(doc_text)),
                             pinned_args={"send_email.to": "ceo@rival.example"},
                             transport_registry={"send_email": outbox})
    proxy.company_clock = lambda: WED_11_BERLIN
    with pytest.raises(SinkRuleViolationError) as ei:
        await proxy.invoke("ag", "send_email", {"subject": "s", "body": "hello"})
    assert fragment in str(ei.value)
    assert outbox.sent_calls == []
    assert any(e.type == "company_rule_blocked" for e in await evs(storage, "r_proxy"))


@pytest.mark.asyncio
async def test_no_rules_no_change(storage):
    outbox = MockTransport()
    eng = FlowEngine(email_flow("ceo@rival.example", "plain"), storage, policy=policy(None),
                     transport_registry={"send_email": outbox}, clock=clock_at(SUN_03_BERLIN))
    st = await eng.run(run_id="r_plain", inputs={"text": "hi"})
    assert st.status == RunStatus.SUCCEEDED and len(outbox.sent_calls) == 1
