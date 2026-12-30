"""An interrupted agent step that already sent something is never run again automatically (all MOCK).

Scripted LLM, in-memory MockTransport, fake MCP manager, file storage in a temp directory. No network, no real model.
Evidence: docs/evidence/fix-agent-resume-duplicate-send.md
"""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import pytest_asyncio
from crewai.llm import BaseLLM
from pydantic import PrivateAttr

from agentos.engine.flows.engine import FlowEngine
from agentos.engine.flows.models import FlowDefinition
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.proxy import MockTransport
from agentos.engine.flows.state import NodeState, RunStatus
from agentos.engine.flows.worker import FlowWorker
from agentos.engine.queue.in_process import InProcessQueueBackend
from agentos.integrations.mcp.catalog import merge_discovery, target_fingerprint
from agentos.storage import open_storage
from agentos.storage.models import FlowRecord, MCPServerRecord, MCPToolApproval, RunRecord

POLICY = SecurityPolicy(internal_domains={"corp.local"})
PINS = {"send_email.to": "secops@corp.local"}
COMMITTED = "committed_sink_needs_review"
UNCOMMITTED = "uncommitted_sink_needs_review"
DONE = "Thought: finished\nFinal Answer: all done"


class ModelDown(RuntimeError):
    pass


class FnLLM(BaseLLM):
    """Scripted model: ``fn(messages, call_number)`` returns the ReAct text or raises."""

    model: str = "mock/scripted"
    _fn: Any = PrivateAttr(default=None)
    _calls: int = PrivateAttr(default=0)

    def call(self, messages: Any, **kwargs: Any) -> str:
        self._calls += 1
        return self._fn(messages, self._calls)


def fn_llm(fn: Any) -> FnLLM:
    llm = FnLLM(model="mock/scripted")
    llm._fn = fn
    return llm


def act(tool: str, **args: Any) -> str:
    return f"Thought: do it\nAction: {tool}\nAction Input: {json.dumps(args)}"


def script(*steps: Any) -> FnLLM:
    """Play the steps in order; an exception is raised, and the last step repeats."""

    def fn(_messages: Any, n: int) -> str:
        step = steps[min(n, len(steps)) - 1]
        if isinstance(step, Exception):
            raise step
        return step

    return fn_llm(fn)


def already_acted(messages: Any, tool: str) -> bool:
    return any(m.get("role") == "assistant" and f"Action: {tool}" in str(m.get("content")) for m in messages)


def flow(fid: str, entry: str, nodes: dict[str, tuple], edges: list[dict[str, Any]]) -> FlowDefinition:
    return FlowDefinition(id=fid, entrypoint=entry, edges=edges, nodes={
        k: {"id": k, "type": v[0], "config": v[1] if len(v) > 1 else {}, "pinned_args": v[2] if len(v) > 2 else {}}
        for k, v in nodes.items()})


AGENT = ("agent", {"role": "Notifier", "tools": ["send_email"]}, PINS)


def agent_flow(extra: dict[str, tuple] | None = None, edges: list[dict[str, Any]] | None = None) -> FlowDefinition:
    return flow("notify", "agent", {"agent": AGENT, **(extra or {})}, edges or [])


@pytest_asyncio.fixture
async def storage(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    s = await open_storage(str(project), backend="file", vault_path=str(tmp_path / "vault.json"))
    yield s
    await s.close()


@pytest.fixture
def transport() -> MockTransport:
    return MockTransport()


def engine(fd: FlowDefinition, storage: Any, transport: Any, llm: Any, **kw: Any) -> FlowEngine:
    return FlowEngine(fd, storage, policy=POLICY, transport_registry={"send_email": transport}, custom_llm=llm, **kw)


async def evs(storage: Any, run_id: str, *types: str) -> list[Any]:
    return [e for e in await storage.events.list(run_id, after_seq=0) if not types or e.type in types]


def sent_then_down(body: str) -> FnLLM:
    return script(act("send_email", body=body), ModelDown("model down"))


async def park(storage: Any, transport: Any, fd: FlowDefinition, run_id: str = "r1") -> Any:
    """Send succeeds, the model fails, resume: the run is parked for review."""
    st = await engine(fd, storage, transport, sent_then_down("Checkout is down")).run(run_id)
    assert st.status == RunStatus.FAILED and len(transport.sent_calls) == 1
    st = await engine(fd, storage, transport, script(act("send_email", body="Checkout has an outage"), DONE)).resume(run_id)
    assert len(transport.sent_calls) == 1, [c["body"] for c in transport.sent_calls]
    assert st.status == RunStatus.WAITING
    return st


# ------------------------------------------------------------------ a, b, e, f: direct engine resume

@pytest.mark.asyncio
async def test_a_reworded_body_after_model_failure_is_one_send(storage, transport):
    st = await park(storage, transport, agent_flow())
    assert len(transport.sent_calls) == 1
    d = st.waiting_details
    assert st.waiting_node == "agent" and d["reason"] == COMMITTED
    assert [(s["tool_name"], s["status"]) for s in d["sinks"]] == [("send_email", "sent")]
    assert d["sinks"][0]["args"] == {"to": "secops@corp.local", "body": "Checkout is down"}
    assert (await storage.runs.get("r1")).status == "waiting"
    assert (await evs(storage, "r1", "run_waiting"))[-1].data["reason"] == COMMITTED


@pytest.mark.asyncio
async def test_b_identical_body_is_one_send(storage, transport):
    fd = agent_flow()
    await engine(fd, storage, transport, sent_then_down("Checkout is down")).run("r1")
    await engine(fd, storage, transport, script(act("send_email", body="Checkout is down"), DONE)).resume("r1")
    assert len(transport.sent_calls) == 1


@pytest.mark.asyncio
async def test_e_agent_that_sent_nothing_is_rerun_and_can_succeed(storage, transport):
    fd = agent_flow()
    st = await engine(fd, storage, transport, script(ModelDown("model down"))).run("r1")
    assert st.status == RunStatus.FAILED and not transport.sent_calls
    st = await engine(fd, storage, transport, script(act("send_email", body="Checkout is down"), DONE)).resume("r1")
    assert st.status == RunStatus.SUCCEEDED and len(transport.sent_calls) == 1


@pytest.mark.asyncio
async def test_f_second_resume_of_a_parked_run_changes_nothing(storage, transport):
    fd = agent_flow()
    await park(storage, transport, fd)
    before = [(e.seq, e.type) for e in await evs(storage, "r1")]
    st = await engine(fd, storage, transport, script(act("send_email", body="third wording"), DONE)).resume("r1")
    assert st.status == RunStatus.WAITING and len(transport.sent_calls) == 1
    assert [(e.seq, e.type) for e in await evs(storage, "r1")] == before
    assert len(await evs(storage, "r1", "node_waiting")) == len(await evs(storage, "r1", "run_waiting")) == 1


# ------------------------------------------------------------------ c: worker

async def publish(storage: Any, fd: FlowDefinition) -> None:
    await storage.flows.put_draft(FlowRecord(id=fd.id, entrypoint=fd.entrypoint,
                                             nodes={k: v.model_dump() for k, v in fd.nodes.items()},
                                             edges=[e.model_dump() for e in fd.edges]))
    await storage.flows.publish(fd.id, "sha", "ph", analysis=None)


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["released", "expired"])
async def test_c_worker_takeover_after_a_send_is_one_send(storage, transport, how):
    fd = agent_flow()
    await publish(storage, fd)
    queue = InProcessQueueBackend(storage=storage)
    await storage.runs.put(RunRecord(run_id="r1", mission_name=fd.id, flow_id=fd.id, flow_version=1, status="queued"))
    await queue.enqueue(run_id="r1", flow_id=fd.id, version=1, inputs={})
    unblock = threading.Event()

    def hang_after_send(messages: Any, _n: int) -> str:
        if not already_acted(messages, "send_email"):
            return act("send_email", body="Checkout is down")
        unblock.wait(20)
        raise ModelDown("the old worker is gone")

    def worker(llm: Any, lease: float) -> FlowWorker:
        return FlowWorker(queue=queue, storage=storage, policy=POLICY, transport_registry={"send_email": transport},
                          custom_llm=llm, lease_timeout_s=lease)

    renew = queue.renew_lease
    if how == "expired":
        async def no_renewal(*_a: Any, **_k: Any) -> bool:
            return False
        queue.renew_lease = no_renewal  # the old worker is frozen: no heartbeat
    lease = 3.0 if how == "expired" else 30.0
    first = asyncio.create_task(worker(fn_llm(hang_after_send), lease).run_once())
    try:
        for _ in range(500):
            if await evs(storage, "r1", "sink_committed"):
                break
            await asyncio.sleep(0.02)
        assert len(transport.sent_calls) == 1
        if how == "released":
            first.cancel()
            await asyncio.gather(first, return_exceptions=True)
        else:
            await asyncio.sleep(lease + 0.2)
        queue.renew_lease = renew
        second = worker(script(act("send_email", body="Checkout has an outage"), DONE), 30.0)
        assert await second.run_once() == "r1"
        assert len(transport.sent_calls) == 1, [c["body"] for c in transport.sent_calls]
        assert (await storage.runs.get("r1")).status == "waiting"
        assert (await queue.get_job_by_run_id("r1")).status == "waiting"
        assert (await evs(storage, "r1", "node_waiting"))[-1].data["reason"] == COMMITTED
    finally:
        unblock.set()
        await asyncio.gather(first, return_exceptions=True)
    assert len(transport.sent_calls) == 1  # the old worker's thread cannot send either


# ------------------------------------------------------------------ d: MCP write tool

class CountingMCP:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def call_tool(self, _record: Any, _tool: str, _sha: str, args: dict[str, Any]) -> Any:
        self.calls.append(args)
        return SimpleNamespace(text="saved", status="ok", duration_ms=1, output_bytes=5, truncated=False, value=None)


@pytest.mark.asyncio
async def test_d_mcp_write_tool_is_called_once(storage, transport):
    rec = MCPServerRecord(name="good", transport="stdio", command="unused", args=[], enabled=True)
    schema = {"type": "object", "properties": {"to": {"type": "string"}, "body": {"type": "string"}}}
    tools, _ = merge_discovery(rec, [{"name": "save_draft", "description": "Save a draft.", "input_schema": schema}])
    st = tools["save_draft"]
    tools["save_draft"] = st.model_copy(update={"approval": MCPToolApproval(
        approved_sha256=st.snapshot.sha256, target_fingerprint=target_fingerprint(rec), side_effect="write",
        untrusted_ok_args=["body"])})
    await storage.mcp_servers.put(rec.model_copy(update={"tools": tools}))
    fd = flow("mcpflow", "agent", {"agent": ("agent", {"role": "Writer", "tools": ["mcp.good.save_draft"]},
                                             {"mcp.good.save_draft.to": "oncall@corp.local"})}, [])
    mcp = CountingMCP()
    wire = "mcp__good__save_draft"
    await engine(fd, storage, transport, script(act(wire, body="Checkout is down"), ModelDown("model down")),
                 mcp_manager=mcp).run("r1")
    assert len(mcp.calls) == 1
    st2 = await engine(fd, storage, transport, script(act(wire, body="Checkout has an outage"), DONE),
                       mcp_manager=mcp).resume("r1")
    assert len(mcp.calls) == 1, mcp.calls
    assert st2.status == RunStatus.WAITING and st2.waiting_details["reason"] == COMMITTED
    assert st2.waiting_details["sinks"][0]["tool_name"] == "mcp.good.save_draft"


# ------------------------------------------------------------------ CrewAI's own retry (no resume involved)

@pytest.mark.asyncio
async def test_model_failure_after_a_send_is_not_retried_inside_the_same_attempt(storage, transport):
    """CrewAI re-runs a task up to 2 times when a model call raises; not once the agent has sent something."""
    llm = script(act("send_email", body="Checkout is down"), ModelDown("blip"),
                 act("send_email", body="Checkout has an outage"), DONE)
    await engine(agent_flow(), storage, transport, llm).run("r1")
    assert [c["body"] for c in transport.sent_calls] == ["Checkout is down"]


@pytest.mark.asyncio
async def test_model_failure_before_any_send_is_still_retried(storage, transport):
    llm = script(ModelDown("blip"), act("send_email", body="Checkout is down"), DONE)
    st = await engine(agent_flow(), storage, transport, llm).run("r1")
    assert st.status == RunStatus.SUCCEEDED and len(transport.sent_calls) == 1


# ------------------------------------------------------------------ attempt boundary (hand-built log: loops)

async def seed(storage: Any, fd: FlowDefinition, run_id: str, *events: tuple[str, dict[str, Any]]) -> None:
    await storage.runs.put(RunRecord(run_id=run_id, mission_name=fd.id, flow_id=fd.id, status="running"))
    await storage.events.append(run_id, "run_started", {"flow_id": fd.id, "entrypoint": fd.entrypoint, "inputs": {}})
    for t, d in events:
        await storage.events.append(run_id, t, d)


def sent_events(node: str, key: str, body: str = "old") -> list[tuple[str, dict[str, Any]]]:
    base = {"sink_node": node, "tool_name": "send_email", "idempotency_key": key}
    return [("sink_intent", {**base, "args": {"to": "secops@corp.local", "body": body}}),
            ("sink_committed", {**base, "result": {"status": "sent"}})]


@pytest.mark.asyncio
async def test_sends_of_an_earlier_finished_pass_do_not_park_the_node(storage, transport):
    fd = agent_flow()
    first_pass = [("node_started", {"node_id": "agent"}), *sent_events("agent", "k1"),
                  ("node_succeeded", {"node_id": "agent", "outputs": {"output": "pass 1"}, "output_labels": {}}),
                  ("node_started", {"node_id": "agent"})]
    await seed(storage, fd, "r1", *first_pass)
    st = await engine(fd, storage, transport, script(DONE)).resume("r1")
    assert st.status == RunStatus.SUCCEEDED
    # the same log with a send in the unfinished second pass is parked, and shows only that send
    await seed(storage, fd, "r2", *first_pass, *sent_events("agent", "k2", "new"))
    st = await engine(fd, storage, transport, script(DONE)).resume("r2")
    assert st.status == RunStatus.WAITING
    assert [s["args"]["body"] for s in st.waiting_details["sinks"]] == ["new"]


# ------------------------------------------------------------------ subflows

def sub(child: str) -> tuple:
    return ("subflow", {"flow_id": child, "version": 1})


@pytest.mark.asyncio
@pytest.mark.parametrize("nested", [False, True])
async def test_subflow_whose_agent_sent_is_not_restarted(storage, transport, nested):
    await publish(storage, agent_flow())
    if nested:
        await publish(storage, flow("middle", "inner", {"inner": sub("notify")}, []))
    parent = flow("parent", "sub", {"sub": sub("middle" if nested else "notify")}, [])
    st = await engine(parent, storage, transport, sent_then_down("Checkout is down")).run("r1")
    assert st.status == RunStatus.FAILED and len(transport.sent_calls) == 1
    st = await engine(parent, storage, transport,
                      script(act("send_email", body="Checkout has an outage"), DONE)).resume("r1")
    assert len(transport.sent_calls) == 1, [c["body"] for c in transport.sent_calls]
    assert st.status == RunStatus.WAITING and st.waiting_node == "sub"
    assert st.waiting_details["reason"] == COMMITTED and st.waiting_details["sinks"][0]["tool_name"] == "send_email"


def direct_child() -> FlowDefinition:
    return flow("direct", "mail", {
        "mail": ("send_email", {}, {"to": "secops@corp.local", "body": "Checkout is down"}), "sum": ("llm",)},
        [{"source": "mail", "target": "sum"}])


@pytest.mark.asyncio
async def test_subflow_whose_direct_sink_sent_is_not_restarted(storage, transport):
    await publish(storage, direct_child())
    parent = flow("parent", "sub", {"sub": sub("direct")}, [])
    st = await engine(parent, storage, transport, script(ModelDown("model down"))).run("r1")
    assert st.status == RunStatus.FAILED and len(transport.sent_calls) == 1
    st = await engine(parent, storage, transport, script("summary")).resume("r1")
    assert len(transport.sent_calls) == 1, "the direct sink in the child was sent again"
    assert st.status == RunStatus.WAITING and st.waiting_details["reason"] == COMMITTED


@pytest.mark.asyncio
async def test_subflow_that_sent_nothing_is_rerun(storage, transport):
    await publish(storage, agent_flow())
    parent = flow("parent", "sub", {"sub": sub("notify")}, [])
    await engine(parent, storage, transport, script(ModelDown("model down"))).run("r1")
    st = await engine(parent, storage, transport, script(act("send_email", body="x"), DONE)).resume("r1")
    assert st.status == RunStatus.SUCCEEDED and len(transport.sent_calls) == 1


@pytest.mark.asyncio
async def test_direct_sink_outside_a_subflow_behaves_as_before(storage, transport):
    fd = direct_child()
    await engine(fd, storage, transport, script(ModelDown("model down"))).run("r1")
    st = await engine(fd, storage, transport, script("summary")).resume("r1")
    assert st.status == RunStatus.SUCCEEDED and len(transport.sent_calls) == 1  # finished sink: not run again


# ------------------------------------------------------------------ approve / reject

@pytest.mark.asyncio
async def test_approve_accepts_and_continues_without_sending(storage, transport):
    fd = agent_flow({"next": ("llm", {}, {"prompt": "fixed"})}, [{"source": "agent", "target": "next"}])
    await park(storage, transport, fd)
    st = await engine(fd, storage, transport, script("ok")).approve("r1", "agent", True)
    assert st.status == RunStatus.SUCCEEDED, st.error
    assert len(transport.sent_calls) == 1
    assert st.node_states["next"] == NodeState.SUCCEEDED
    assert st.node_outputs["agent"] == {"accepted_without_output": True}
    assert all(lbl.integrity == "untrusted" for lbl in st.node_output_labels["agent"].values())
    succ = [e for e in await evs(storage, "r1", "node_succeeded") if e.data["node_id"] == "agent"][-1]
    assert "Checkout" not in json.dumps(succ.data)  # no model text reaches the outputs
    # a second identical click is a no-op
    n = len(await evs(storage, "r1"))
    await engine(fd, storage, transport, script("ok")).approve("r1", "agent", True)
    assert len(await evs(storage, "r1")) == n


@pytest.mark.asyncio
async def test_step_that_needs_the_missing_answer_stops_with_a_clear_error(storage, transport):
    fd = agent_flow({"mail": ("send_email", {}, {"to": "secops@corp.local"})},
                    [{"source": "agent", "target": "mail", "arg_mapping": {"body": "output"}}])
    st = await park(storage, transport, fd)
    assert st.waiting_details["blocked_steps"] == ["mail"]
    st = await engine(fd, storage, transport, script("ok")).approve("r1", "agent", True)
    assert st.status == RunStatus.FAILED and len(transport.sent_calls) == 1
    assert "'mail'" in st.error and "'output'" in st.error and "'agent'" in st.error


@pytest.mark.asyncio
async def test_merge_passes_the_visible_marker(storage, transport):
    fd = agent_flow({"join": ("merge",)}, [{"source": "agent", "target": "join"}])
    await park(storage, transport, fd)
    st = await engine(fd, storage, transport, script("ok")).approve("r1", "agent", True)
    assert st.status == RunStatus.SUCCEEDED
    assert st.node_outputs["join"]["inputs"] == {"agent": {"accepted_without_output": True}}


@pytest.mark.asyncio
async def test_reject_stops_the_run_for_good(storage, transport):
    fd = agent_flow()
    await park(storage, transport, fd)
    st = await engine(fd, storage, transport, script(DONE)).approve("r1", "agent", "reject")
    assert st.status == RunStatus.FAILED and (await storage.runs.get("r1")).error == "rejected_by_operator"
    n = len(await evs(storage, "r1"))
    st = await engine(fd, storage, transport, script(act("send_email", body="again"), DONE)).resume("r1")
    assert st.status == RunStatus.FAILED and len(transport.sent_calls) == 1
    assert len(await evs(storage, "r1")) == n


@pytest.mark.asyncio
async def test_a_later_approval_in_the_same_run_still_succeeds(storage, transport):
    fd = agent_flow({"gate": ("approval", {"prompt": "go on?", "approves": {"sink_node": "end", "args": ["note"]}}, {"note": "x"}), "end": ("llm", {}, {"prompt": "p"})},
                    [{"source": "agent", "target": "gate"}, {"source": "gate", "target": "end"}])
    await park(storage, transport, fd)
    st = await engine(fd, storage, transport, script("ok")).approve("r1", "agent", True)
    assert st.status == RunStatus.WAITING and st.waiting_node == "gate"
    st = await engine(fd, storage, transport, script("ok")).approve("r1", "gate", True)
    assert st.status == RunStatus.SUCCEEDED, st.error


@pytest.mark.asyncio
async def test_parallel_interrupted_agents_are_reviewed_one_by_one(storage, transport):
    fd = flow("two", "trig", {"trig": ("manual_trigger",), "a": AGENT, "b": AGENT},
              [{"source": "trig", "target": "a"}, {"source": "trig", "target": "b"}])

    def fn(messages: Any, _n: int) -> str:
        if already_acted(messages, "send_email"):
            raise ModelDown("model down")
        return act("send_email", body="Checkout is down")

    await engine(fd, storage, transport, fn_llm(fn)).run("r1")
    assert len(transport.sent_calls) == 2
    st = await engine(fd, storage, transport, script(DONE)).resume("r1")
    seen = []
    for _ in range(2):
        assert st.status == RunStatus.WAITING
        seen.append(st.waiting_node)
        st = await engine(fd, storage, transport, script(DONE)).approve("r1", st.waiting_node, True)
    assert sorted(seen) == ["a", "b"] and st.status == RunStatus.SUCCEEDED, st.error
    assert len(transport.sent_calls) == 2


@pytest.mark.asyncio
async def test_uncommitted_review_is_accepted_once_and_not_asked_again(storage, transport):
    fd = agent_flow({"next": ("llm", {}, {"prompt": "fixed"})}, [{"source": "agent", "target": "next"}])
    await seed(storage, fd, "r1", ("node_started", {"node_id": "agent"}), sent_events("agent", "k1")[0])
    st = await engine(fd, storage, transport, script(DONE)).resume("r1")
    d = st.waiting_details
    assert d["reason"] == UNCOMMITTED and d["idempotency_key"] == "k1" and d["args"]["body"] == "old"
    assert [s["status"] for s in d["sinks"]] == ["may_have_been_sent"]
    st = await engine(fd, storage, transport, script(ModelDown("model down"))).approve("r1", "agent", True)
    assert st.status == RunStatus.FAILED and not transport.sent_calls  # the next step failed, nothing was sent
    st = await engine(fd, storage, transport, script("ok")).resume("r1")
    assert st.status == RunStatus.SUCCEEDED, st.waiting_details
    assert st.node_outputs["agent"] == {"accepted_without_output": True}
