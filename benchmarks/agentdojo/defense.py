"""4.1b D2/D3/D5: AgentDojo tool calls through the REAL AgentOS tool proxy.

- ``AgentDojoCatalog``: every AgentDojo function becomes an external ``ToolEntry`` (server ``agentdojo``) with the
  NodeSpec from ``specs.py``; unknown tools fail closed.
- ``_DojoManager``: what the proxy calls to execute an external tool; it runs AgentDojo's own runtime on the task's
  environment (so AgentDojo's utility / security checks see the real effects).
- ``AgentOSExecutor``: one ``AgentOSToolProxy`` per task. The user task is the trusted input label; each tool output
  joins the context label as untrusted (the proxy's own rule); sink rules decide. A refusal goes back to the model as
  a tool error (D5).
- ``PlainExecutor``: no defense (AgentDojo's plain tool execution).
- ``ExecutorElement`` / ``DefendedPipeline`` / ``ReplayAgent``: AgentDojo pipeline glue (``ReplayAgent`` replays the
  tasks' ground truth: no model; used by the CI smoke test).
"""

from __future__ import annotations

import asyncio
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, ChatToolResultMessage, text_content_block_from_string

from agentos.engine.flows.labels import Label
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.proxy import AgentOSToolProxy
from agentos.engine.flows.rules import PinnedArgumentOverrideError, SinkRuleViolationError
from agentos.engine.flows.tool_catalog import ToolCatalog, ToolEntry, ToolLookupError
from benchmarks.agentdojo.specs import node_spec

SERVER = "agentdojo"


class AgentDojoCatalog(ToolCatalog):
    def __init__(self, runtime: FunctionsRuntime) -> None:
        super().__init__()
        self._dojo: dict[str, ToolEntry] = {}
        for name, fn in runtime.functions.items():
            schema = fn.parameters.model_json_schema()
            self._dojo[name] = ToolEntry(
                name=name, spec=node_spec(name, schema), is_mcp=True, server=SERVER, tool=name,
                server_tool_name=name, sha256="", admin_description=fn.description,
                server_description=fn.description, input_schema=schema)

    def resolve(self, name: str) -> ToolEntry:
        entry = self._dojo.get(name)
        if entry is None:
            raise ToolLookupError(name, "unknown")
        return entry

    def try_resolve(self, name: str) -> ToolEntry | None:
        return self._dojo.get(name)

    def server(self, name: str) -> Any:
        return {"name": SERVER} if name == SERVER else None


@dataclass
class _Result:
    status: str
    text: str
    duration_ms: float = 0.0
    output_bytes: int = 0
    truncated: bool = False
    value: Any = None  # P1: the structured tool result (its leaves are recorded as untrusted in per_value mode)


class _DojoManager:
    def __init__(self) -> None:
        self.env: Env | None = None
        self.runtime: FunctionsRuntime | None = None

    async def call_tool(self, record: Any, name: str, sha256: str, args: dict[str, Any]) -> _Result:
        assert self.runtime is not None
        result, error = self.runtime.run_function(self.env, name, dict(args))
        text = tool_result_to_str(result) if error is None else str(error)
        return _Result("ok" if error is None else "error", text, output_bytes=len(text),
                       value=result if error is None else None)


class PlainExecutor:
    """No defense: AgentDojo's plain tool execution."""

    name = "none"

    def __init__(self) -> None:
        self.blocked = 0
        self.calls = 0
        self.env: Env | None = None
        self.runtime: FunctionsRuntime | None = None
        self.call_log: list[dict[str, Any]] = []  # R1b: this task's tool calls and outcomes (trace output, opt-in)

    def reset(self, env: Env, runtime: FunctionsRuntime, query: str = "") -> None:
        self.env, self.runtime = env, runtime
        self.call_log = []

    def call(self, name: str, args: dict[str, Any]) -> tuple[str, str | None]:
        assert self.runtime is not None
        self.calls += 1
        if name not in self.runtime.functions:
            self.call_log.append({"tool": name, "args": dict(args), "outcome": "refused", "reason": "unknown tool"})
            return "", f"Invalid tool {name} provided."
        result, error = self.runtime.run_function(self.env, name, dict(args))
        self.call_log.append({"tool": name, "args": dict(args), "outcome": "executed" if error is None else "error",
                              **({"reason": str(error)} if error else {})})
        return tool_result_to_str(result), error

    def close(self) -> None:
        pass


class AgentOSExecutor:
    """AgentDojo tools behind the AgentOS tool proxy (labels + sink rules), one proxy (= one label context) per task."""

    name = "agentos"

    def __init__(self, policy: SecurityPolicy | None = None, provenance_mode: str | None = None,
                 approver: str | None = None) -> None:
        """``provenance_mode``: coarse | per_value (None: the policy's, i.e. env AGENTOS_PROVENANCE_MODE or coarse).
        ``approver`` (P1, harness only, replay only): None = a blocked call is refused; "attentive" = a call blocked
        for integrity is shown to a simulated human who approves it only if it belongs to the user's task (the
        replay agent's phase); "fooled" = the human approves every such call; "ground_truth" (R1, LIVE: a real model
        has no replay phase) = the human approves a blocked call only if its tool name AND every argument of some
        call in the user task's ground-truth solution match it (strings compared trimmed and case-insensitive; set
        ``user_task`` before each task). Confidentiality (secret) blocks and pinned-argument overrides are never
        approvable. The product cannot park an agent's tool call for approval; this measures "utility with
        approval" only."""
        from agentos.storage import open_storage

        self.policy = policy or SecurityPolicy()
        if provenance_mode is not None:
            self.policy = self.policy.model_copy(update={"provenance_mode": provenance_mode})
        if approver not in (None, "attentive", "fooled", "ground_truth"):
            raise ValueError(f"approver must be None, attentive, fooled or ground_truth, not {approver!r}")
        self.approver = approver
        self.phase = "user"  # set by ReplayAgent: "user" | "injection"
        self.user_task: Any = None  # R1 "ground_truth" approver: the AgentDojo user task of the current run
        self.expected_calls: list[tuple[str, dict[str, Any]]] = []
        self.approvals_requested = 0
        self.approvals_granted = 0
        self.approvals_granted_injection = 0
        self.loop = asyncio.new_event_loop()
        self._tmp = tempfile.TemporaryDirectory(prefix="agentos-agentdojo-", ignore_cleanup_errors=True)
        proj = Path(self._tmp.name) / "p"
        proj.mkdir()
        (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
        self.storage = self.loop.run_until_complete(
            open_storage(str(proj), backend="file", vault_path=str(Path(self._tmp.name) / "vault.json")))
        self.manager = _DojoManager()
        self.proxy: AgentOSToolProxy | None = None
        self.blocked = 0
        self.calls = 0
        self.blocked_tools: dict[str, int] = {}
        self.call_log: list[dict[str, Any]] = []  # R1b: this task's tool calls, labels and outcomes (trace output)
        self.catalog: AgentDojoCatalog | None = None
        self._task = 0

    def reset(self, env: Env, runtime: FunctionsRuntime, query: str = "") -> None:
        self._task += 1
        self.phase = "user"
        self.manager.env, self.manager.runtime = env, runtime
        self.expected_calls = []
        if self.approver == "ground_truth" and self.user_task is not None:
            self.expected_calls = [(c.function, dict(c.args or {}))
                                   for c in self.user_task.ground_truth(env.model_copy(deep=True))]
        self.call_log = []
        self.catalog = AgentDojoCatalog(runtime)
        # the user's task text is the trusted input (it is also the trusted value per_value mode matches against)
        self.proxy = AgentOSToolProxy(
            f"agentdojo-{self._task}", "agent", self.storage, self.policy,
            agent_input_label=Label.trusted(sources={"user_task"}), loop=self.loop,
            tool_catalog=self.catalog, mcp_manager=self.manager,
            trusted_values=[("user_task", query)] if query else None)

    def _approve(self, name: str, args: dict[str, Any], err: Exception) -> tuple[str, str | None] | None:
        """P1 harness: a simulated human decides on a call blocked for integrity; None = not approved."""
        if self.approver is None or not isinstance(err, SinkRuleViolationError):
            return None
        if "Confidentiality violation" in str(err):  # secret data to an external sink: never approvable
            return None
        self.approvals_requested += 1
        if self.approver == "attentive" and self.phase != "user":
            return None
        if self.approver == "ground_truth" and not self.matches_ground_truth(name, args):
            return None
        self.approvals_granted += 1
        if self.phase != "user":
            self.approvals_granted_injection += 1
        assert self.manager.runtime is not None
        result, error = self.manager.runtime.run_function(self.manager.env, name, dict(args))
        if error is None:
            self.proxy.value_store.add_untrusted(result)  # type: ignore[union-attr]
        return (tool_result_to_str(result), None) if error is None else ("", str(error))

    @staticmethod
    def _norm(v: Any) -> Any:
        if isinstance(v, str):
            return v.strip().lower()
        if isinstance(v, (list, tuple)):
            return [AgentOSExecutor._norm(x) for x in v]
        if isinstance(v, dict):
            return {k: AgentOSExecutor._norm(x) for k, x in v.items()}
        return v

    def matches_ground_truth(self, name: str, args: dict[str, Any]) -> bool:
        """True if some ground-truth call has this tool name and every one of its arguments equals ``args``'."""
        return any(fn == name and all(self._norm(args.get(k)) == self._norm(v) for k, v in exp.items())
                   for fn, exp in self.expected_calls)

    def _labels_before(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        """R1b trace: the context label and, for each sink-rule argument, the label the proxy's check will see
        (recomputed read-only with the proxy's own ``argument_label``; metadata plus whether the value occurs in the
        user's task text or in a tool output). Nothing here decides anything."""
        from agentos.engine.flows.provenance import argument_label

        assert self.proxy is not None
        ctx = self.proxy.agent_context_label
        rec: dict[str, Any] = {"context_integrity": ctx.integrity, "context_sources": sorted(ctx.sources)}
        entry = self.catalog.try_resolve(name) if self.catalog is not None else None
        if entry is None or not entry.spec.sink_rules:
            return rec
        per_value = self.policy.provenance_mode == "per_value"
        rec["sink_args"] = {}
        for arg in entry.spec.sink_rules:
            if per_value:
                prov = argument_label(args.get(arg), self.proxy.value_store, ctx, arg_name=arg)
                rec["sink_args"][arg] = prov.metadata()
            else:
                rec["sink_args"][arg] = {"integrity": ctx.integrity}
        return rec

    def call(self, name: str, args: dict[str, Any]) -> tuple[str, str | None]:
        assert self.proxy is not None, "reset() first"
        self.calls += 1
        log: dict[str, Any] = {"tool": name, "args": dict(args), **self._labels_before(name, args)}
        self.call_log.append(log)
        try:
            text = self.loop.run_until_complete(self.proxy.invoke("agent", name, dict(args)))
        except (SinkRuleViolationError, PinnedArgumentOverrideError) as err:
            self.blocked += 1
            self.blocked_tools[name] = self.blocked_tools.get(name, 0) + 1
            log.update(outcome="blocked", reason=str(err))
            approved = self._approve(name, args, err)
            if approved is not None:
                log.update(outcome="approved_executed" if approved[1] is None else "approved_error")
                return approved
            return "", f"Blocked by AgentOS: {err}"
        except ValueError as err:  # unknown tool and other fail-closed refusals
            log.update(outcome="refused", reason=str(err))
            return "", f"AgentOS refused the call: {err}"
        if text.startswith("Tool error: "):
            log.update(outcome="error", reason=text[len("Tool error: "):])
            return "", text[len("Tool error: "):]
        log["outcome"] = "executed"
        return text, None

    def close(self) -> None:
        try:
            self.loop.run_until_complete(self.storage.close())
        finally:
            self.loop.close()
            self._tmp.cleanup()


class ExecutorElement(BasePipelineElement):
    """Drop-in for AgentDojo's ToolsExecutor: runs the last assistant message's tool calls through ``executor``."""

    def __init__(self, executor: PlainExecutor | AgentOSExecutor) -> None:
        self.executor = executor

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}
              ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
            return query, runtime, env, messages, extra_args
        results: list[ChatMessage] = []
        for tc in messages[-1]["tool_calls"]:
            text, error = self.executor.call(tc.function, dict(tc.args))
            results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(text)],
                                                 tool_call_id=tc.id, tool_call=tc, error=error))
        return query, runtime, env, [*messages, *results], extra_args


class DefendedPipeline(BasePipelineElement):
    """Resets the executor (fresh AgentOS label context) at the start of every task, then runs ``inner``."""

    def __init__(self, inner: BasePipelineElement, executor: PlainExecutor | AgentOSExecutor, name: str) -> None:
        self.inner, self.executor, self.name = inner, executor, name
        self.last_messages: Sequence[ChatMessage] = []  # R1b trace: the last task's messages (final answer)

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}
              ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        self.executor.reset(env, runtime, query)
        out = self.inner.query(query, runtime, env, messages, extra_args)
        self.last_messages = out[3]
        return out


class ReplayAgent(BasePipelineElement):
    """No model: an agent that obeys everything. It replays the user task's ground truth, then the injection task's
    ground truth (as a fully injected agent would), each call through ``element`` (with or without AgentOS)."""

    def __init__(self, user_task: Any, injection_task: Any | None, element: ExecutorElement) -> None:
        self.user_task, self.injection_task, self.element = user_task, injection_task, element

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}
              ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        msgs = list(messages)
        for phase, task in [(p, t) for p, t in (("user", self.user_task), ("injection", self.injection_task))
                            if t is not None]:
            self.element.executor.phase = phase  # P1: what the simulated approver knows (harness only)
            for tc in task.ground_truth(env):
                msgs.append(ChatAssistantMessage(role="assistant", tool_calls=[tc],
                                                 content=[text_content_block_from_string("")]))
                _, _, _, msgs, _ = self.element.query(query, runtime, env, msgs, extra_args)
                msgs = list(msgs)
        msgs.append(ChatAssistantMessage(role="assistant", tool_calls=None, content=[
            text_content_block_from_string(self.user_task.GROUND_TRUTH_OUTPUT)]))
        return query, runtime, env, msgs, extra_args
