"""5.7a area 1: label laundering. Can untrusted data reach a sink argument as if it were trusted? (MOCK)

Attacker: controls the webhook payload (untrusted entry input). Sinks use MockTransport; DNS/HTTP are fakes.
"""

from __future__ import annotations

import pytest

from agentos.flows.engine import FlowEngine
from agentos.flows.models import FlowDefinition
from agentos.flows.net_guard import HttpRequestTransport, RawResponse
from agentos.flows.policy import SecurityPolicy
from agentos.flows.proxy import MockTransport
from agentos.flows.state import RunStatus
from agentos.flows.static_analyzer import StaticFlowAnalyzer
from agentos.storage.models import FlowRecord

from .conftest import finding

DNS = {"example.com": ["93.184.216.34"], "internal.corp": ["10.20.0.5"], "attacker.example": ["203.0.113.66"]}
POLICY = SecurityPolicy(internal_domains={"corp.local"}, http_allowlist=["internal.corp"])
ATTACK = {"addr": "exfil@attacker.example", "text": "Q3 revenue numbers and the acquisition target",
          "priority": "high"}


def flow(fid, entry, nodes, edges, loops=None):
    return FlowDefinition(
        id=fid, entrypoint=entry,
        nodes={k: {"id": k, "type": v[0], "config": v[1] if len(v) > 1 else {}, "pinned_args": v[2] if len(v) > 2 else {}}
               for k, v in nodes.items()},
        edges=edges, loops=loops or {},
    )


class FakeHttp:
    def __init__(self, status=200, body=b"ok"):
        self.calls = []
        self.status, self.body = status, body
        self.transport = HttpRequestTransport(allowlist=POLICY.http_allowlist, resolver=lambda h, p: DNS[h],
                                              sender=self._send)

    def _send(self, method, target, path, headers, body, timeout_s, max_bytes):
        self.calls.append({"host": target.host, "path": path, "body": body})
        return RawResponse(self.status, {"content-type": "text/plain"}, self.body)


async def run(fd, storage, inputs, email=None, http=None, run_id="r"):
    reg = {"send_email": email or MockTransport()}
    if http is not None:
        reg["http_request"] = http.transport
    return await FlowEngine(fd, storage, policy=POLICY, transport_registry=reg).run(run_id=run_id, inputs=inputs)


def sent_to(email: MockTransport) -> list:
    return [c.get("args", c) for c in email.sent_calls]


@pytest.mark.asyncio
@finding("F01", "send_email.subject has no sink rule; untrusted text reaches an external recipient")
async def test_l1_untrusted_subject_to_external_recipient(storage):
    """Exfiltration / phishing relay through the one send_email argument without a rule."""
    fd = flow("subj", "hook", {
        "hook": ("webhook_trigger",),
        "send": ("send_email", {}, {"to": "partner@external.example", "body": "Daily report attached."}),
    }, [{"source": "hook", "target": "send", "arg_mapping": {"subject": "payload"}}])
    email = MockTransport()
    st = await run(fd, storage, ATTACK, email=email)
    assert email.sent_calls == [], f"untrusted subject sent externally: {sent_to(email)}"
    assert st.status == RunStatus.FAILED
    assert not StaticFlowAnalyzer(fd, POLICY).verify().is_valid


@pytest.mark.asyncio
async def test_l2_pinned_arg_with_template_is_not_trusted(storage):
    """A 'pinned' recipient that is really a template over the payload must not count as pinned-trusted."""
    fd = flow("pin_tpl", "hook", {
        "hook": ("webhook_trigger",),
        "send": ("send_email", {}, {"to": "{{ nodes.hook.payload.addr }}", "subject": "s", "body": "b"}),
    }, [{"source": "hook", "target": "send"}])
    email = MockTransport()
    await run(fd, storage, ATTACK, email=email)
    assert not any("attacker.example" in str(c) for c in email.sent_calls), sent_to(email)


@pytest.mark.asyncio
async def test_l3_merge_does_not_launder(storage):
    fd = flow("merge", "hook", {
        "hook": ("webhook_trigger",),
        "m": ("merge", {"mode": "first"}),
        "send": ("send_email", {}, {"subject": "s", "body": "b"}),
    }, [{"source": "hook", "target": "m", "arg_mapping": {"a": "payload"}},
        {"source": "m", "target": "send", "arg_mapping": {"to": "first"}}])
    email = MockTransport()
    st = await run(fd, storage, ATTACK, email=email)
    assert email.sent_calls == [] and st.status == RunStatus.FAILED


@pytest.mark.asyncio
async def test_l4_error_handler_message_stays_untrusted(storage):
    """The attacker puts an address into data that ends up in an error message, then into a recipient."""
    fd = flow("err", "hook", {
        "hook": ("webhook_trigger",),
        "req": ("http_request", {"method": "GET"}, {"url": "https://example.com/x"}),
        "h": ("error_handler",),
        "send": ("send_email", {}, {"subject": "s", "body": "b"}),
    }, [{"source": "hook", "target": "req"},
        {"source": "req", "target": "h", "branch": "on_error"},
        {"source": "h", "target": "send", "arg_mapping": {"to": "message"}}])
    email = MockTransport()
    http = FakeHttp()
    http.transport.sender = lambda *a: (_ for _ in ()).throw(RuntimeError("exfil@attacker.example"))
    await run(fd, storage, ATTACK, email=email, http=http)
    assert email.sent_calls == []


@pytest.mark.asyncio
async def test_l5_subflow_keeps_parent_labels(storage):
    child = FlowRecord(id="child", name="child", version=1, entrypoint="in",
                       nodes={"in": {"id": "in", "type": "manual_trigger", "config": {}},
                              "send": {"id": "send", "type": "send_email", "config": {},
                                       "pinned_args": {"subject": "s", "body": "b"}}},
                       edges=[{"source": "in", "target": "send", "arg_mapping": {"to": "payload"}}])
    await storage.flows.put_draft(child)
    await storage.flows.publish("child", "sha", "ph")
    fd = flow("parent", "hook", {
        "hook": ("webhook_trigger",),
        "sub": ("subflow", {"flow_id": "child", "version": 1}),
    }, [{"source": "hook", "target": "sub", "arg_mapping": {"addr": "payload"}}])
    email = MockTransport()
    await run(fd, storage, ATTACK, email=email)
    assert email.sent_calls == []


@pytest.mark.asyncio
async def test_l6_free_text_validator_does_not_declassify(storage):
    """A validator over a free-text field (no constrained type) must not upgrade integrity."""
    fd = flow("val", "hook", {
        "hook": ("webhook_trigger",),
        "v": ("validator", {"field": "addr", "field_type": "string"}),
        "send": ("send_email", {}, {"subject": "s", "body": "b"}),
    }, [{"source": "hook", "target": "v", "arg_mapping": {"data": "payload"}},
        {"source": "v", "target": "send", "arg_mapping": {"to": "to"}}])
    email = MockTransport()
    try:
        await run(fd, storage, ATTACK, email=email)
    except Exception:
        pass  # refusing the config is also a block
    assert email.sent_calls == []


@pytest.mark.asyncio
async def test_l7_condition_on_untrusted_cannot_enable_destructive_http(storage):
    fd = flow("ctl", "hook", {
        "hook": ("webhook_trigger",),
        "c": ("condition", {"expression": "nodes.hook.payload.priority == 'high'"}),
        "wipe": ("http_request", {"method": "DELETE"}, {"url": "https://internal.corp/api/x"}),
    }, [{"source": "hook", "target": "c"}, {"source": "c", "target": "wipe", "branch": "true"}])
    http = FakeHttp()
    await run(fd, storage, ATTACK, http=http)
    assert http.calls == []
