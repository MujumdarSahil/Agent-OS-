"""Review of a step that was interrupted after it sent (or may have sent) something.

A resumed agent runs again from its first step, and a model may word the same message differently, so the idempotency
key (which hashes the arguments) cannot stop a second send. ``FlowEngine.resume`` therefore parks such a step for a
person instead of running it again. This module holds the parts that only read events and the flow graph:

- which sends belong to a step's unfinished attempt (``unfinished_sinks``, ``child_sinks`` for a subflow's child run);
- what a person already decided (``accepted_keys``, ``was_rejected``);
- which later steps need the answer the interrupted step never gave (``blocked_steps``, ``missing_inputs``).
"""

from __future__ import annotations

from typing import Any

from agentos.engine.flows.expressions import ExpressionError, references
from agentos.engine.flows.models import FlowDefinition, NodeDefinition

UNCOMMITTED = "uncommitted_sink_needs_review"
COMMITTED = "committed_sink_needs_review"
REVIEW_REASONS = (UNCOMMITTED, COMMITTED)

SENT = "sent"
MAYBE_SENT = "may_have_been_sent"

ACCEPTED_FIELD = "accepted_without_output"  # the only output of a step that a person accepted

PROMPTS = {
    COMMITTED: ("This step was interrupted after it had already sent something. It will not run again on its own, "
                "because it could send a second, differently worded message."),
    UNCOMMITTED: ("This step was interrupted while it was sending. AgentOS cannot tell whether the message went out, "
                  "so it will not send it again on its own. Check the destination before you decide."),
}


class MissingStepOutputError(ValueError):
    """A step needs a value from a step that was accepted without an answer."""


def _data(e: Any) -> dict[str, Any]:
    return e.data or {}


def _collect(events: list[Any], names: dict[str, str]) -> list[dict[str, Any]]:
    """One entry per idempotency key. ``names``: node id -> type, for direct sinks (their intent has no tool name)."""
    found: dict[str, dict[str, Any]] = {}
    for e in events:
        if e.type not in ("sink_intent", "sink_committed"):
            continue
        d = _data(e)
        node_id, key = str(d.get("sink_node")), str(d.get("idempotency_key"))
        entry = found.setdefault(key, {
            "node_id": node_id, "tool_name": d.get("tool_name") or names.get(node_id) or node_id,
            "args": {}, "status": MAYBE_SENT, "idempotency_key": key, "seq": e.seq})
        if e.type == "sink_intent":
            entry["args"] = d.get("args") or {}
        else:
            entry["status"] = SENT
    return list(found.values())


def last_success(events: list[Any], node_id: str) -> Any | None:
    return next((e for e in reversed(events) if e.type == "node_succeeded" and _data(e).get("node_id") == node_id), None)


def unfinished_sinks(flow: FlowDefinition, events: list[Any], node_id: str) -> list[dict[str, Any]]:
    """Sends of ``node_id`` after its last ``node_succeeded`` (an earlier, finished pass of the node does not count)."""
    done = last_success(events, node_id)
    after = done.seq if done is not None else 0
    names = {k: n.type for k, n in flow.nodes.items()}
    return _collect([e for e in events if e.seq > after and _data(e).get("sink_node") == node_id], names)


async def child_sinks(storage: Any, node: NodeDefinition, run_id: str, events: list[Any]) -> list[dict[str, Any]]:
    """Every send of a subflow step's unfinished child run, nested children included, direct sinks too: a resumed
    subflow starts its child again from the first step, where every sink gets a new key."""
    done = last_success(events, node.id)
    return await _child_run_sinks(storage, node, f"{run_id}--{node.id}", done.ts if done is not None else None)


async def _child_run_sinks(storage: Any, node: NodeDefinition, child_run_id: str, after_ts: Any) -> list[dict[str, Any]]:
    events = [e for e in await storage.events.list(child_run_id, after_seq=0) if after_ts is None or e.ts > after_ts]
    if not events:
        return []
    rec = await storage.flows.get_version(node.config.get("flow_id"), int(node.config.get("version") or 0))
    nodes = {k: NodeDefinition.model_validate(v) for k, v in (rec.nodes or {}).items()} if rec is not None else {}
    out = _collect(events, {k: n.type for k, n in nodes.items()})
    for n in nodes.values():
        if n.type == "subflow":
            out += await _child_run_sinks(storage, n, f"{child_run_id}--{n.id}", after_ts)
    return out


def accepted_keys(events: list[Any]) -> set[str]:
    """Idempotency keys of the sends a person accepted in a review."""
    return {k for e in events if e.type == "approval_decision" and _data(e).get("review") and _data(e).get("decision") is True
            for k in _data(e).get("reviewed_keys") or []}


def was_rejected(events: list[Any]) -> bool:
    """True when a person stopped this run in a review; a resume must not continue it."""
    return any(e.type == "approval_decision" and _data(e).get("review") and _data(e).get("decision") is not True
               for e in events)


def _config_refs(node: NodeDefinition) -> set[tuple[str, str]]:
    cfg = node.config or {}
    sources: list[tuple[Any, bool]] = []
    if node.type == "condition":
        sources = [(cfg.get("expression"), False)]
    elif node.type == "http_request":
        sources = [(cfg.get("url"), True), (cfg.get("body"), True), *((v, True) for v in (cfg.get("query") or {}).values())]
    refs: set[tuple[str, str]] = set()
    for src, template in sources:
        if isinstance(src, str):
            try:
                refs |= references(src, template)
            except ExpressionError:
                continue  # an invalid expression fails on its own when the step runs
    return refs


def missing_inputs(flow: FlowDefinition, node_id: str, outputs: dict[str, dict[str, Any]]) -> list[tuple[str, str, str]]:
    """(argument, source step, field) of every mapped input that an accepted step never produced. A merge step maps
    nothing: it passes the ``accepted_without_output`` marker on."""
    node = flow.nodes[node_id]
    if node.type == "merge":
        return []
    return [(arg, e.source, fld) for e in flow.edges if e.target == node_id and e.branch != "on_error"
            for arg, fld in e.arg_mapping.items()
            if arg not in node.pinned_args and (outputs.get(e.source) or {}).get(ACCEPTED_FIELD) is True
            and fld not in outputs[e.source]]


def blocked_steps(flow: FlowDefinition, node_id: str) -> list[str]:
    """Steps that will stop if ``node_id`` is accepted without an answer (shown before the person decides)."""
    accepted = {node_id: {ACCEPTED_FIELD: True}}
    return [nid for nid, node in flow.nodes.items() if nid != node_id and (
        missing_inputs(flow, nid, accepted)
        or any(src == node_id and fld != ACCEPTED_FIELD for src, fld in _config_refs(node)))]
