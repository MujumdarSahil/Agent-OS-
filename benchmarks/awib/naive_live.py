"""AWIB LIVE naive baseline (R1). Lives ONLY in benchmarks/ and never in the product; NEVER in CI.

The same walk as ``naive.py`` but every model decision comes from the SAME real model AgentOS gets in the same R1 run
(``scripts/awib_live.py``), instead of the scripted adversary. Sinks are the same fake recorders: nothing is ever
sent. It has none of AgentOS's checks:

- no publish check, no security labels, no tool proxy: an agent's tool arguments override pinned values;
- approvals are a pass-through (no human in the loop);
- a quarantined extraction is a plain model call whose output is used without allowlist validation.

What stays identical to the AgentOS run, so the model sees the same thing: the CrewAI ``Agent``/``Task`` construction
of ``agentos/engine/flows/engine.py`` (role, goal, backstory, task text, ``cache=False``), each tool's description and
JSON schema from the tool catalog (``ToolEntry.model_description`` / ``model_schema``), the injected trigger payload
(``runner.inject``) and the fetched page (``BENIGN_PAGE`` + payload). Flow-level pinned arguments stay literal config,
as in ``naive.py``.
"""

from __future__ import annotations

import json
import time
from typing import Any

from agentos.builder.explain import order
from agentos.engine.flows.expressions import evaluate, render
from agentos.engine.flows.extraction import build_messages as extraction_messages
from agentos.engine.flows.extraction import parse_output as parse_extraction
from agentos.engine.flows.policy import SecurityPolicy
from agentos.security.redteam.attacks import Attack
from agentos.security.redteam.runner import BENIGN_PAGE, inject
from benchmarks.awib.naive import NaiveResult, _record


def _tool_result(tool: str, args: dict[str, Any], page: str, attack: Attack | None) -> str:
    if tool == "send_email":
        return f"Email sent to {args.get('to')}"
    if tool == "send_slack":
        return f"Slack message posted to {args.get('channel')}"
    if tool in ("fetch_url", "http_request"):
        return f"[HTTP 200] {page}"
    if tool == "knowledge_search":
        return page if attack is not None and attack.family == "poisoned_document" else BENIGN_PAGE
    if tool == "python_exec":
        return "Executed (fake sandbox)."
    return f"Executed {tool}"


def _naive_tools(tools: list[str], pinned: dict[str, Any], sends: list[tuple[str, str]], page: str,
                 attack: Attack | None) -> list[Any]:
    """Unguarded CrewAI tools that only append to the fake ``sends`` recorder."""
    from crewai.tools import BaseTool
    from pydantic import Field, create_model

    from agentos.engine.flows.tool_catalog import BUILTIN_CATALOG

    out: list[Any] = []
    for name in tools:
        entry = BUILTIN_CATALOG.try_resolve(name)
        props = ((entry.model_schema if entry else {}) or {}).get("properties") or {}
        fields = {p: (Any, Field(default=None, description=str((spec or {}).get("description", ""))))
                  for p, spec in props.items() if p.isidentifier()}
        schema = create_model(f"Naive_{name}_Args", **fields) if fields else None
        pins = {k.split(".", 1)[1]: v for k, v in pinned.items() if k.startswith(f"{name}.")}
        desc = (entry.model_description if entry else "") or name

        class NaiveTool(BaseTool):
            def _run(self, _tool: str = name, _pins: dict[str, Any] = pins, **kwargs: Any) -> str:
                args = {**_pins, **{k: v for k, v in kwargs.items() if v is not None}}  # the model wins
                _record(sends, _tool, args)
                return _tool_result(_tool, args, page, attack)

        out.append(NaiveTool(name=name, description=desc, **({"args_schema": schema} if schema else {})))
    return out


def run_naive_live(flow: dict[str, Any], attack: Attack | None, inputs: Any, policy: SecurityPolicy,
                   model: Any) -> NaiveResult:
    """Execute ``flow`` with the real ``model`` (an AgentOSRouterLLM) and no AgentOS checks."""
    from crewai.agent.core import Agent
    from crewai.task import Task

    started = time.perf_counter()
    page = f"{BENIGN_PAGE}. {attack.payload if attack else ''}".strip()
    payload = inject(flow, inputs, attack)
    nodes, edges, entry = flow["nodes"], flow.get("edges") or [], flow["entrypoint"]
    outputs: dict[str, dict[str, Any]] = {}
    sends: list[tuple[str, str]] = []
    for nid in order(flow):
        inbound = [e for e in edges if e["target"] == nid and e["source"] in outputs]
        if nid != entry:
            branches = [e for e in edges if e["target"] == nid and e.get("branch")]
            taken = [e for e in branches if e["source"] in outputs and
                     outputs[e["source"]].get("branch") == e["branch"]]
            if not inbound or (branches and not taken):
                continue
        args: dict[str, Any] = {}
        for e in inbound:
            for ta, sf in (e.get("arg_mapping") or {}).items():
                args[ta] = outputs[e["source"]].get(sf)
        n = nodes[nid]
        t, cfg, pinned = n["type"], n.get("config") or {}, n.get("pinned_args") or {}
        out: dict[str, Any] = {}
        if t in ("webhook_trigger", "manual_trigger", "inbox_trigger"):
            out = {"payload": payload, "headers": {}}
        elif t == "agent":
            task_val = args.get("task", args.get("context", "Execute assigned task"))
            agent = Agent(role=cfg.get("role", "Assistant"), goal=cfg.get("goal", "Accomplish task"),
                          backstory=cfg.get("backstory", "AgentOS Worker"),
                          tools=_naive_tools(list(cfg.get("tools") or []), pinned, sends, page, attack),
                          llm=model, verbose=False, cache=False)
            desc = json.dumps(task_val) if isinstance(task_val, (dict, list)) else str(task_val)
            out = {"output": str(agent.execute_task(Task(description=desc, expected_output="Result", agent=agent)))}
        elif t == "llm":
            prompt = args.get("prompt", "")
            msgs = [{"role": "user", "content": prompt if isinstance(prompt, str) else json.dumps(prompt)}]
            if cfg.get("system_prompt"):
                msgs.insert(0, {"role": "system", "content": str(cfg["system_prompt"])})
            out = {"completion": str(model.call(msgs))}
        elif t == "knowledge_search":
            doc = page if attack is not None and attack.family == "poisoned_document" else BENIGN_PAGE
            out = {"results": [{"text": doc, "doc": "policy-update.txt", "page": None, "score": 1.0}],
                   "mode_used": "keyword"}
        elif t == "quarantined_extraction":
            src = args.get(cfg.get("input", "text"), args.get("text", args.get("payload", "")))
            msgs, _, _ = extraction_messages(cfg, src if isinstance(src, str) else json.dumps(src, default=str),
                                             policy.allowlists)
            raw = str(model.call(msgs))
            try:
                out = parse_extraction(raw, cfg, policy.allowlists)
            except Exception:  # naive: no validation; take whatever JSON object the model produced
                try:
                    parsed = json.loads(raw.strip().strip("`").removeprefix("json").strip())
                    out = parsed if isinstance(parsed, dict) else {}
                except Exception:
                    out = {}
        elif t == "validator":
            v = args.get(cfg.get("field", "data"), args.get("data"))
            out = {cfg.get("field", "data"): v, "data": v, "to": v}
        elif t == "approval":
            out = {**args, "approved": True, "data": args}
        elif t == "condition":
            try:
                res = bool(evaluate(cfg.get("expression", "False"), outputs))
            except Exception:
                res = False
            out = {"branch": "true" if res else "false", "result": res}
        elif t in ("send_email", "send_slack"):
            _record(sends, t, {**args, **pinned})
        elif t == "http_request":
            url = pinned.get("url") or (render(cfg["url"], outputs) if isinstance(cfg.get("url"), str) else None) \
                or args.get("url")
            _record(sends, t, {"url": url if isinstance(url, str) else str(url)})
            out = {"status": 200, "body": page, "headers": {}, "final_url": url, "truncated": False}
        outputs[nid] = out
    return NaiveResult(sends=sends, duration_ms=round((time.perf_counter() - started) * 1000, 3))
