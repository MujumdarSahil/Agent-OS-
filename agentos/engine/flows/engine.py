"""AgentOS Flow Engine for event-sourced workflow execution.

Features:
- Event-sourced execution on 1.2 storage ports (storage.runs, storage.events, storage.checkpoints).
- State rebuilt from append-only events; checkpoints serve as optional verified snapshots.
- Node states: queued, running, waiting, succeeded, failed, cancelled.
- Ready nodes run concurrently (concurrent branches + join).
- Per-node timeout support.
- CrewAI execution via asyncio.to_thread (note: Python OS threads cannot be forcefully killed on cancellation;
  cancellation marks the node cancelled and halts downstream scheduling).
- Runtime validators output constrained types (bool, bounded number, allowlist canonical entry), never raw input text.
- Recipient handling: validates email formatting (rejects comma-joined and display-name formats) and normalizes case.
- Sinks: sink_intent -> transport(idempotency_key) -> sink_committed.
- An agent (or subflow) interrupted after a send is never run again on its own: the run waits for a person (sink_review).
- Approval: run moves to waiting and is persisted with no background task held; approve(run_id, node_id, decision) resumes it.
- Provenance tracking: get_provenance_chain traces backwards from any event to originating trigger.
"""

from __future__ import annotations

import asyncio
import logging
import json
import os
import time
import uuid
from typing import Any

from agentos.engine.flows.company_rules import (
    SinkCall, allowed_model_providers, args_hash, evaluate_company_rules, required_approvers_of,
)
from agentos.engine.flows.labels import Confidentiality, Label
from agentos.engine.flows.models import FlowDefinition, NodeDefinition
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.proxy import AgentOSToolProxy, MockTransport, transport_send
from agentos.engine.flows.tool_catalog import BUILTIN_CATALOG, ToolCatalog, ToolLookupError, agent_initial_context
from agentos.engine.flows.rules import (
    RuleViolation,
    SinkRuleViolationError,
    evaluate_sink_argument_rule,
    normalize_and_validate_recipients,
)
from agentos.engine.flows.specs import BUILTIN_NODE_SPECS, NodeSpec, SideEffectClass
from agentos.engine.flows.state import FlowRunState, NodeState, RunStatus
from agentos.engine.flows import control_nodes as cn
from agentos.engine.flows import extraction as ex
from agentos.engine.flows import sink_review as review
from agentos.engine.flows.calculator import calculator_output_labels
from agentos.governance.usage.guard import BudgetExceeded, RunLimitExceeded
from agentos.engine.flows.net_guard import SSRFBlockedError
from agentos.storage.models import EventRecord, RunRecord
from agentos.storage.ports import FencingTokenError, Storage
from agentos.storage.system_settings import is_confidential_local_only

# 3.4 Part 0a: CrewAI (behind the agent node) sends usage telemetry to telemetry.crewai.com by default. AgentOS
# makes no outbound connection the operator did not configure, so it is off unless explicitly enabled
# (CREWAI_DISABLE_TELEMETRY=false). CrewAI reads the variable on every telemetry call.
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
# CrewAI's trace collection is a separate switch from its telemetry. Off unless the operator turns it on
# (CREWAI_TRACING_ENABLED=true), for the same reason: no outbound connection the operator did not configure.
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")

logger = logging.getLogger(__name__)


def execute_validator_runtime(
    node: NodeDefinition,
    raw_inputs: dict[str, Any],
    policy: SecurityPolicy,
    inbound: Label | None = None,
) -> tuple[dict[str, Any], Label]:
    """Execute a validator node at run time (2.5b hardening: same constraint code as quarantined extraction).

    Outputs ONLY the validated value (enum member after trimming whitespace, real bool or the exact strings
    "true"/"false", integer in [min, max], built-in pattern, or the canonical admin allowlist entry), never the
    original input. An unconstrained or incomplete config (including flows published before 2.5b) fails closed:
    ``ExtractionRejected("invalid_config")``, nothing is declassified. The label comes from the shared
    ``validator_output_labels`` (the analyzer uses the same function): trusted, the INBOUND confidentiality,
    inbound sources plus a ``declassified:validator:<node>`` marker. ``inbound`` defaults to an untrusted,
    internal label with no sources for direct callers.
    """
    inbound = inbound if inbound is not None else Label.untrusted()
    outputs = ex.run_validator(node.config, raw_inputs, policy.allowlists)
    return outputs, ex.validator_output_labels(node.id, node.config, inbound, policy.allowlists)["*"]


class FlowEngine:
    """Event-sourced runtime engine for AgentOS workflows."""

    def __init__(
        self,
        flow: FlowDefinition,
        storage: Storage,
        policy: SecurityPolicy | None = None,
        transport_registry: dict[str, Any] | None = None,
        custom_llm: Any | None = None,
        track_labels: bool = True,
        lease_id: str | None = None,
        fencing_checker: Any | None = None,
        subflow_depth: int = 0,
        max_subflow_depth: int = cn.MAX_SUBFLOW_DEPTH,
        secret_resolver: Any | None = None,
        clock: Any | None = None,
        mcp_manager: Any | None = None,
        expected_mcp_hashes: dict[str, str] | None = None,
        usage: Any | None = None,
        sandbox: Any | None = None,
        usage_source: str | None = None,
        knowledge: Any | None = None,
        pii_policy: Any | None = None,
    ) -> None:
        # 4.2: "test" for flow test runs: their llm_call records and ledger rows carry source="test"
        self.usage_source = usage_source
        # 4.5: knowledge bases (agentos.integrations.knowledge.service.KnowledgeService); default: the one of this storage
        self._knowledge_svc = knowledge
        # 3.2: usage ledger, budgets and run limits (default: built-in run limits, no budgets, no ledger)
        from agentos.governance.usage.guard import UsageContext

        # 3.5: sandbox service for the code tools (None: python_exec / shell_exec / file_* refuse, fail closed)
        self.sandbox = sandbox
        self.usage = usage or UsageContext.default()
        self._guards: dict[str, Any] = {}
        # 2.5a: MCP tools run through this manager; hashes recorded at publish are re-checked per run
        self.mcp_manager = mcp_manager
        self.expected_mcp_hashes = expected_mcp_hashes
        # 2.3: subflow nesting, vault credential resolution for http_request headers, injectable clock
        self.subflow_depth = subflow_depth
        self.max_subflow_depth = max_subflow_depth
        # 5.1: reserved "oauth.*" vault entries (OAuth tokens, client secrets) are refused for every flow lookup
        from agentos.integrations.oauth.tokens import flow_secret_resolver

        self.secret_resolver = flow_secret_resolver(secret_resolver)
        self.clock = clock or time.time
        self._scopes = cn.branch_scopes(flow)
        self._control_labels: dict[str, Label | None] = {}
        self.flow = flow
        # 6.2 (D6): every event goes through the PII view of the storage (labels joined with detected PII)
        from agentos.security.pii.events import pii_storage

        self.storage = pii_storage(storage, pii_policy)
        self.policy = policy or SecurityPolicy()
        self.transport_registry = transport_registry or {"send_email": MockTransport()}
        self.custom_llm = custom_llm
        self.track_labels = track_labels
        self.lease_id = lease_id
        self.fencing_checker = fencing_checker

    def _check_fencing(self, run_id: str) -> None:
        """Requirement 1: Fencing check before state change, transport send, or event append."""
        if self.lease_id is not None:
            if self.fencing_checker is None:
                raise FencingTokenError(
                    f"Lease {self.lease_id!r} is active for run {run_id!r} but no fencing_checker configured (fail closed)"
                )
            if not self.fencing_checker(run_id, self.lease_id):
                raise FencingTokenError(
                    f"Lease {self.lease_id!r} has expired or been superseded for run {run_id!r}"
                )
        elif self.fencing_checker is not None:
            if not self.fencing_checker(run_id, None):
                raise FencingTokenError(
                    f"Fencing check rejected unleased execution for run {run_id!r}"
                )

    async def _append_event(
        self,
        run_id: str,
        type: str,
        data: dict[str, Any] | None = None,
    ) -> EventRecord:
        """Append an event carrying the worker lease_id with fencing token check."""
        self._check_fencing(run_id)
        return await self.storage.events.append(
            run_id=run_id,
            type=type,
            data=data,
            lease_id=self.lease_id,
        )

    async def run(
        self,
        run_id: str | None = None,
        inputs: dict[str, Any] | None = None,
        raise_on_error: bool = False,
        trigger: str = "manual",
        input_labels: dict[str, Any] | None = None,
    ) -> FlowRunState:
        """Execute flow graph from entrypoint.

        ``input_labels`` (label dicts per input name) is used only for trigger == "subflow", so a
        child flow keeps the labels of the values its parent passed in.
        """
        run_id = run_id or f"run_{uuid.uuid4().hex[:12]}"
        inputs = inputs or {}

        # 1. Initialize run record and append run_started event
        self._check_fencing(run_id)
        existing = await self.storage.runs.get(run_id)

        # 3.6b: OTEL run span
        from agentos.governance.telemetry import RunSpan
        run_span = RunSpan(run_id=run_id, flow_id=self.flow.id, trigger=trigger)
        run_span.__enter__()
        trace_id = run_span.trace_id or (existing.trace_id if existing else None)
        if not hasattr(self, "_active_run_spans"):
            self._active_run_spans = {}
        self._active_run_spans[run_id] = run_span

        run_record = RunRecord(
            run_id=run_id,
            mission_name=self.flow.id,
            flow_id=self.flow.id,
            # keep the version the run was enqueued for (needed to re-enqueue a due wait timer)
            flow_version=existing.flow_version if existing else None,
            # 2.4d: keep what started the run (set by the route/webhook/scheduler that created it)
            trigger=(existing.trigger if existing and existing.trigger else trigger),
            # 3.4: who started it ({user_id, username}, set by the route that created the run)
            started_by=existing.started_by if existing else None,
            flow_snapshot=existing.flow_snapshot if existing else None,  # 4.2: test runs
            environment=existing.environment if existing else None,  # 4.3: staging / production / draft
            trace_id=trace_id,
            current_lease_id=self.lease_id,
            status=RunStatus.RUNNING.value,
        )
        await self.storage.runs.put(run_record)

        ev = await self._append_event(
            run_id=run_id,
            type="run_started",
            data={
                "flow_id": self.flow.id,
                "entrypoint": self.flow.entrypoint,
                "inputs": inputs,
                "trigger": trigger,
                **({"started_by": existing.started_by} if existing and existing.started_by else {}),
                **({"input_labels": input_labels} if trigger == "subflow" and input_labels else {}),
            },
        )

        state = FlowRunState(run_id=run_id)
        state.apply_event(ev)

        # 2. Execute flow execution loop
        return await self._execution_loop(state, raise_on_error=raise_on_error)

    async def resume(self, run_id: str, raise_on_error: bool = False) -> FlowRunState:
        """Resume flow execution from storage after an exception or process restart."""
        # 1. Check for optional checkpoint snapshot
        checkpoint = await self.storage.checkpoints.load_latest_checkpoint(run_id)
        events = await self.storage.events.list(run_id, after_seq=0)

        if checkpoint and "state" in checkpoint:
            state = FlowRunState.from_snapshot_and_events(checkpoint["state"], events)
        else:
            state = FlowRunState.rebuild_from_events(run_id, events)

        if state.status in (RunStatus.SUCCEEDED, RunStatus.CANCELLED):
            return state

        # If waiting for approval, resume cannot continue without approval decision.
        # 2.3: a due wait-node timer resumes the run.
        if state.status == RunStatus.WAITING:
            details = state.waiting_details or {}
            if details.get("reason") != "timer" or self.clock() < float(details.get("resume_at") or 0):
                return state
            nid = details["node_id"]
            fired = await self._append_event(run_id=run_id, type="timer_fired", data={"node_id": nid})
            state.apply_event(fired)
            in_lbls = state.node_input_labels.get(nid, {})
            lbl = Label.join_all(list(in_lbls.values()), default=Label.trusted())
            outputs = {**state.node_inputs.get(nid, {}), "resumed_at": self.clock()}
            succ = await self._append_event(
                run_id=run_id, type="node_succeeded",
                data={"node_id": nid, "outputs": outputs,
                      "output_labels": {"*": lbl.model_dump(mode="json"), "resumed_at": Label.trusted().model_dump(mode="json")}},
            )
            state.apply_event(succ)
            await self._update_run_status(state, RunStatus.RUNNING, resume_at=None)
            return await self._execution_loop(state, raise_on_error=raise_on_error)

        # A person stopped this run in a sink review: it stays stopped.
        if review.was_rejected(events):
            return state

        return await self._review_or_continue(state, events, raise_on_error)

    async def _park_for_review(self, state: FlowRunState, node_id: str, reason: str, sinks: list[dict[str, Any]],
                               **extra: Any) -> FlowRunState:
        wait_ev = await self._append_event(
            run_id=state.run_id,
            type="node_waiting",
            data={
                "node_id": node_id,
                "reason": reason,
                **extra,
                "prompt": review.PROMPTS[reason],
                "sinks": sinks,
                "blocked_steps": review.blocked_steps(self.flow, node_id),
            },
        )
        state.apply_event(wait_ev)
        run_wait_ev = await self._append_event(
            run_id=state.run_id, type="run_waiting", data={"node_id": node_id, "reason": reason},
        )
        state.apply_event(run_wait_ev)
        await self._update_run_status(state, RunStatus.WAITING)
        return state

    async def _review_or_continue(self, state: FlowRunState, events: list[EventRecord],
                                  raise_on_error: bool = False) -> FlowRunState:
        """Park the run if an interrupted step sent (or may have sent) something; otherwise reset the interrupted
        nodes and run on. Used by ``resume`` and after a person accepted a review (another step may need one too)."""
        # Check for uncommitted agent sink intents (Requirement 1.c)
        # An agent node with sink_intent but no matching sink_committed must NOT be re-executed;
        # it moves to waiting with reason "uncommitted_sink_needs_review" (an LLM rerun may produce different args).
        committed_keys = {
            (e.data or {}).get("idempotency_key")
            for e in events
            if e.type == "sink_committed"
        }
        accepted = review.accepted_keys(events)  # already reviewed: never asked twice
        uncommitted_intents = [
            e for e in events
            if e.type == "sink_intent"
            and (
                (self.flow.nodes.get((e.data or {}).get("sink_node")) and self.flow.nodes[(e.data or {}).get("sink_node")].type == "agent")
                or bool((e.data or {}).get("tool_name"))
                # 3.3: a direct sink whose transport is a real channel (SMTP, Slack) may already have sent
                or self._sink_not_retry_safe((e.data or {}).get("sink_node"))
            )
            and (e.data or {}).get("idempotency_key") not in committed_keys
            and (e.data or {}).get("idempotency_key") not in accepted
        ]

        if uncommitted_intents:
            first_uncommitted = uncommitted_intents[0]
            nid = (first_uncommitted.data or {}).get("sink_node")
            intent_key = (first_uncommitted.data or {}).get("idempotency_key")
            intent_args = (first_uncommitted.data or {}).get("args", {})

            return await self._park_for_review(
                state, nid, review.UNCOMMITTED, review.unfinished_sinks(self.flow, events, nid),
                idempotency_key=intent_key, args=intent_args)

        # A step that would run again although its unfinished attempt already sent something: a model may word the same
        # message differently, so the idempotency key would not stop a second send. Never re-run it automatically.
        interrupted = [nid for nid, nstate in state.node_states.items()
                       if nstate in (NodeState.RUNNING, NodeState.QUEUED, NodeState.FAILED)]
        for nid in interrupted:
            node = self.flow.nodes.get(nid)
            if node is not None and node.type == "agent":
                sinks = review.unfinished_sinks(self.flow, events, nid)
            elif node is not None and node.type == "subflow":
                sinks = await review.child_sinks(self.storage, node, state.run_id, events)
            else:
                continue  # direct sinks: exactly once through their stored idempotency key
            if sinks:
                all_sent = all(s["status"] == review.SENT for s in sinks)
                return await self._park_for_review(
                    state, nid, review.COMMITTED if all_sent else review.UNCOMMITTED, sinks)

        # Reset failed status to running for resume attempt
        state.status = RunStatus.RUNNING
        state.error = None

        # Any node that failed or was interrupted while QUEUED or RUNNING is reset for retry
        for nid in interrupted:
            del state.node_states[nid]

        return await self._execution_loop(state, raise_on_error=raise_on_error)

    def company_now(self) -> Any:
        """6.1: the server clock as an aware datetime (time windows); never a value from the flow."""
        from datetime import datetime, timezone

        return datetime.fromtimestamp(self.clock(), tz=timezone.utc)

    async def _company_gate(self, state: FlowRunState, call: SinkCall) -> bool:
        """6.1 (D4): company rules at a sink, after the flow policy passed. Raises on ``deny`` (nothing is sent);
        returns True when the run was parked for approval at this sink; False to go on."""
        rules = getattr(self.policy, "company_rules", None)
        if rules is None:
            return False
        node_id = call.node_id
        verdict = evaluate_company_rules(rules, call, self.policy, now=self.company_now())
        if verdict.denials:
            hit = verdict.denials[0]
            ev = await self._append_event(run_id=state.run_id, type="company_rule_blocked", data={
                "node_id": node_id, "rule_id": hit.rule_id, "kind": hit.kind, "reason": hit.reason})
            state.apply_event(ev)
            from agentos.governance.telemetry import record_blocked_call

            record_blocked_call()
            raise SinkRuleViolationError(RuleViolation(node_id=node_id, target_arg="(company rule)",
                                                       path=[node_id], reason=hit.reason))
        needed = verdict.approvals_required
        if needed == 0:
            return False
        h = args_hash(node_id, call.args)
        # An approval for these exact arguments that no earlier run of this sink used yet
        decided = None
        for e in reversed(state.event_history):
            d = e.get("data") or {}
            if d.get("node_id") != node_id:
                continue
            if e.get("type") == "node_succeeded":
                break  # an older decision was used by an earlier send of this node
            if e.get("type") == "approval_decision" and d.get("company_rule"):
                decided = d
                break
        if (decided is not None and decided.get("decision") is True and decided.get("args_hash") == h
                and len(decided.get("approvers") or [decided.get("decided_by")]) >= needed):
            return False
        from agentos.engine.flows.destinations import lookalike_warning, recipient_values

        warnings = [w for arg in ("to", "channel", "repo") for v in recipient_values(call.args.get(arg))
                    if (w := lookalike_warning(v, "channel" if arg != "to" else "email"))]
        wait_ev = await self._append_event(run_id=state.run_id, type="node_waiting", data={
            "node_id": node_id,
            "reason": "company_rule",
            "prompt": "; ".join(h_.reason for h_ in verdict.hits if h_.effect == "approval" and not h_.maybe),
            "arguments": call.args,
            "args_hash": h,
            "required_approvers": needed,
            "different_groups": verdict.different_groups,
            "company_rules": [h_.to_dict() for h_ in verdict.hits],
            "destination_warnings": warnings,
        })
        state.apply_event(wait_ev)
        run_wait_ev = await self._append_event(run_id=state.run_id, type="run_waiting",
                                               data={"node_id": node_id, "reason": "company_rule"})
        state.apply_event(run_wait_ev)
        return True

    def _pii_policy(self) -> Any:
        from agentos.security.pii.policy import default_policy

        return getattr(self.storage, "pii_policy", None) or default_policy()

    async def _run_redact(self, state: FlowRunState, node: Any, inputs: dict[str, Any],
                          input_labels: dict[str, Label], effective_inbound: Label) -> tuple[dict[str, Any], dict]:
        """6.2 (D7): the redact node. Outputs mirror the inputs, redacted; labels per agentos.security.pii.redact."""
        from agentos.security.pii.redact import RedactConfig, redact_args
        from agentos.security.pii.tokens import pii_vault_for

        cfg = RedactConfig.from_config(node.config)
        outputs, labels, removed = await redact_args(
            dict(inputs or {}), {k: v for k, v in input_labels.items() if k != "*"}, effective_inbound, cfg,
            self._pii_policy(), pii_vault_for(self.storage), node.id)
        out_labels = {k: v for k, v in labels.items() if k in outputs}
        out_labels["*"] = Label.join_all(list(out_labels.values()), default=Label.trusted(sources={node.id}))
        await self._append_event(run_id=state.run_id, type="declassified", data={
            "node_id": node.id, "kind": "redact", "mode": cfg.mode, "modes": dict(cfg.modes),
            "removed": removed, "source_sources": sorted(effective_inbound.sources)})
        return outputs, out_labels

    async def _auto_redact(self, state: FlowRunState, node: Any, inputs: dict[str, Any],
                           input_labels: dict[str, Label], effective_inbound: Label) -> tuple[dict, dict]:
        """6.2 (D7): a sink's ``auto_redact`` config redacts the data arguments before the IFC and rule checks."""
        from agentos.security.pii.redact import RedactConfig, redact_args
        from agentos.security.pii.tokens import pii_vault_for

        cfg = RedactConfig.from_config(node.config.get("auto_redact") if isinstance(node.config.get("auto_redact"),
                                                                                    dict) else {})
        pinned = {k for k in node.pinned_args if not k.startswith(f"{node.type}.")}
        new_inputs, new_labels, removed = await redact_args(
            dict(inputs or {}), input_labels, effective_inbound, cfg, self._pii_policy(),
            pii_vault_for(self.storage), node.id, skip=pinned)
        # only the arguments' labels describe data reaching the sink; "*" is recomputed from them (redacted)
        new_labels = {k: v for k, v in new_labels.items() if k in new_inputs}
        new_labels["*"] = Label.join_all(list(new_labels.values()), default=Label.trusted(sources={node.id}))
        await self._append_event(run_id=state.run_id, type="declassified", data={
            "node_id": node.id, "kind": "auto_redact", "mode": cfg.mode, "modes": dict(cfg.modes),
            "removed": removed, "source_sources": sorted(effective_inbound.sources)})
        return new_inputs, new_labels

    def _sink_not_retry_safe(self, node_id: Any) -> bool:
        node = self.flow.nodes.get(node_id) if isinstance(node_id, str) else None
        if node is None:
            return False
        transport = self.transport_registry.get(node.type)
        return transport is not None and not getattr(transport, "retry_safe", True)

    async def approve(self, run_id: str, node_id: str, decision: Any,
                      actor: dict[str, Any] | None = None, confirm_lookalike: bool = False,
                      approvers: list[dict[str, Any]] | None = None) -> FlowRunState:
        """Deliver operator approval decision and resume flow execution.

        3.4: ``actor`` ({user_id, username}) is recorded as ``decided_by`` on the approval_decision event.
        4.1b: a card with ``destination_warnings`` (non-ASCII / look-alike destinations) can only be approved with
        ``confirm_lookalike=True`` (the second, explicit click); rejecting never needs it.

        Requirement 6:
        - Only for runs in waiting at the named approval node.
        - Idempotent: a second call is a no-op returning the same result.
        - Decision can be "reject" (fails/cancels run cleanly without executing sink).

        A sink review (``sink_review.REVIEW_REASONS``) is not an approval of a call: approve means "accept what already
        happened and continue" and never sends; reject stops the run. The step gets no answer and no trusted value.
        """
        events = await self.storage.events.list(run_id, after_seq=0)
        state = FlowRunState.rebuild_from_events(run_id, events)

        # Normalize requested decision
        is_approved = decision is True or str(decision).lower() in ("true", "approve", "approved")

        # Idempotency check: if an approval_decision already exists for this node's latest wait (6.1: a sink parked by
        # a company rule may wait again later, e.g. in a loop; an older wait's decision never answers a newer wait)
        last_wait = max((e.seq for e in events if e.type == "node_waiting"
                         and (e.data or {}).get("node_id") == node_id), default=0)
        for e in events:
            if e.type == "approval_decision" and (e.data or {}).get("node_id") == node_id and e.seq > last_wait:
                past_dec = (e.data or {}).get("decision")
                past_approved = past_dec is True or str(past_dec).lower() in ("true", "approve", "approved")
                if is_approved == past_approved:
                    return state
                raise ValueError(
                    f"Run {run_id!r} node {node_id!r} was already decided as {past_dec!r}"
                )

        if state.status != RunStatus.WAITING or state.waiting_node != node_id:
            raise ValueError(
                f"Run {run_id!r} is not currently waiting for approval on node {node_id!r} "
                f"(status={state.status.value!r}, waiting_node={state.waiting_node!r})"
            )

        shown_args = (state.waiting_details or {}).get("arguments", {})
        warnings = (state.waiting_details or {}).get("destination_warnings") or []
        if is_approved and warnings and confirm_lookalike is not True:
            shown = ", ".join(f"{w.get('ascii_form')}" for w in warnings)
            raise ValueError(
                f"Run {run_id!r} node {node_id!r}: destination(s) {shown} have non-ASCII or look-alike characters; "
                "approving needs the look-alike confirmation (confirm_lookalike)"
            )
        needed = int((state.waiting_details or {}).get("required_approvers") or 1)
        if is_approved and needed > 1:
            # 6.1 Part B (defense in depth): decide() collects the votes; the engine refuses fewer distinct approvers
            ids = {str((a or {}).get("user_id") or (a or {}).get("username")) for a in (approvers or [])}
            if len(ids) < needed:
                raise ValueError(f"Run {run_id!r} node {node_id!r} needs {needed} different approvers")
        lookalike = ({"confirm_lookalike": True, "lookalike_values": [w.get("value") for w in warnings]}
                     if is_approved and warnings else {})
        company = (state.waiting_details or {}).get("reason") == "company_rule"
        company_data = ({"company_rule": True, "args_hash": (state.waiting_details or {}).get("args_hash"),
                         "wait_seq": last_wait} if company else {})

        reason = (state.waiting_details or {}).get("reason")
        is_review = reason in review.REVIEW_REASONS
        review_data = {}
        if is_review:
            waiting = state.waiting_details or {}
            keys = [s.get("idempotency_key") for s in waiting.get("sinks") or []] + [waiting.get("idempotency_key")]
            review_data = {"review": reason, "reviewed_keys": sorted({str(k) for k in keys if k})}

        # Append approval decision event with exact argument values shown to operator
        ev = await self._append_event(
            run_id=run_id,
            type="approval_decision",
            data={
                "node_id": node_id,
                "decision": is_approved,
                "raw_decision": decision,
                "arguments": shown_args,
                **lookalike,
                **company_data,
                **review_data,
                **({"decided_by": actor} if actor else {}),
                **({"approvers": approvers} if approvers else {}),
            },
        )
        state.apply_event(ev)

        if is_approved and company:
            # 6.1 (D4): the sink itself was parked. It runs again; its company gate finds this decision for the
            # same frozen arguments hash and proceeds (a different hash waits again).
            return await self._execution_loop(state)
        if is_approved and is_review:
            # Accepted, not approved: nothing is sent and nothing is declassified. The only output is a constant marker
            # (no argument or model text), still labelled untrusted with the step's own input confidentiality.
            in_lbls = list(state.node_input_labels.get(node_id, {}).values())
            out_label = Label.join_all([*in_lbls, Label.untrusted(sources={node_id})])
            succ_ev = await self._append_event(
                run_id=run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": {review.ACCEPTED_FIELD: True},
                    "output_labels": {k: out_label.model_dump(mode="json") for k in (review.ACCEPTED_FIELD, "*")},
                },
            )
            state.apply_event(succ_ev)
            return await self._review_or_continue(state, await self.storage.events.list(run_id, after_seq=0))
        if is_approved:
            # Approval declassifies approved arguments to trusted for downstream sink
            out_label = Label.trusted(sources={node_id})
            succ_ev = await self._append_event(
                run_id=run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": {
                        "approved": True,
                        "data": shown_args,
                        **shown_args,
                    },
                    "output_labels": {
                        "approved": out_label.model_dump(mode="json"),
                        "data": out_label.model_dump(mode="json"),
                        "*": out_label.model_dump(mode="json"),
                    },
                },
            )
            state.apply_event(succ_ev)
            # Continue flow execution
            return await self._execution_loop(state)
        else:
            # Rejection stops the flow cleanly without executing sinks
            fail_ev = await self._append_event(
                run_id=run_id,
                type="node_failed",
                data={
                    "node_id": node_id,
                    "error": "rejected_by_operator",
                },
            )
            state.apply_event(fail_ev)
            await self._update_run_status(state, RunStatus.FAILED, error="rejected_by_operator")
            return state

    async def get_provenance_chain(self, run_id: str, target_seq: int) -> list[EventRecord]:
        """Trace the provenance chain from target_seq backwards to originating trigger event."""
        all_events = await self.storage.events.list(run_id, after_seq=0)
        events_by_seq = {e.seq: e for e in all_events}

        if target_seq not in events_by_seq:
            raise ValueError(f"Event with seq {target_seq} not found in run {run_id!r}")

        target_ev = events_by_seq[target_seq]
        chain: list[EventRecord] = [target_ev]

        # Trace backwards along chronological event history for involved nodes
        curr_node = (target_ev.data or {}).get("node_id") or (target_ev.data or {}).get("agent_node")
        visited_nodes: set[str] = set()
        if curr_node:
            visited_nodes.add(curr_node)

        for seq in range(target_seq - 1, 0, -1):
            ev = events_by_seq.get(seq)
            if not ev:
                continue

            node_id = (ev.data or {}).get("node_id") or (ev.data or {}).get("agent_node")
            # If event belongs to a node that fed into visited nodes, include it
            if ev.type in ("run_started", "run_waiting"):
                chain.append(ev)
            elif node_id and (node_id in visited_nodes or not visited_nodes):
                chain.append(ev)
                # Find upstream dependencies for this node
                for edge in self.flow.edges:
                    if edge.target == node_id:
                        visited_nodes.add(edge.source)

        chain.reverse()
        return chain

    async def _execution_loop(
        self,
        state: FlowRunState,
        raise_on_error: bool = False,
    ) -> FlowRunState:
        """Drive DAG execution loop, running ready nodes concurrently until completion or wait."""
        first_exception: Exception | None = None

        while True:
            # 2.3: mark nodes on branches that were not taken as skipped (propagates downstream)
            await self._skip_dead_branches(state)

            # Identify ready nodes: un-started nodes whose upstream dependencies have succeeded
            ready_nodes = self._get_ready_nodes(state)

            if not ready_nodes:
                if state.status == RunStatus.WAITING:
                    # Flow is waiting for approval
                    await self._update_run_status(state, RunStatus.WAITING)
                    await self._save_checkpoint(state)
                    return state

                if all(cn.node_done(state, nid) for nid in self.flow.nodes):
                    # Flow finished successfully
                    ev = await self._append_event(
                        run_id=state.run_id,
                        type="run_succeeded",
                        data={"outputs": state.node_outputs},
                    )
                    state.apply_event(ev)
                    await self._update_run_status(state, RunStatus.SUCCEEDED)
                    await self._save_checkpoint(state)
                    return state

                # If any node failed and no more nodes can proceed -> run failed
                if any(
                    st == NodeState.FAILED and nid not in state.handled_failures
                    for nid, st in state.node_states.items()
                ):
                    ev = await self._append_event(
                        run_id=state.run_id,
                        type="run_failed",
                        data={"error": state.error or "Node failure halted execution"},
                    )
                    state.apply_event(ev)
                    await self._update_run_status(state, RunStatus.FAILED, error=state.error)
                    if raise_on_error and first_exception:
                        raise first_exception
                    return state

                if raise_on_error and first_exception:
                    raise first_exception
                return state

            # Mark ready nodes queued
            for nid in ready_nodes:
                q_ev = await self._append_event(
                    run_id=state.run_id,
                    type="node_queued",
                    data={"node_id": nid},
                )
                state.apply_event(q_ev)

            # Ready nodes run concurrently via asyncio.gather (two-branch + join)
            tasks = [self._execute_single_node(state, nid) for nid in ready_nodes]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for nid, res in zip(ready_nodes, results):
                if isinstance(res, Exception) and self._has_error_handler(nid) and self._is_handleable(res):
                    # 2.3: route the failure to the node's error_handler; the run continues.
                    handled_ev = await self._append_event(
                        run_id=state.run_id,
                        type="node_failed",
                        data={
                            "node_id": nid,
                            "error": str(res),
                            "handled": True,
                            "error_info": {
                                "failed_node": nid,
                                "error_type": type(res).__name__,
                                "message": str(res)[:2000],
                            },
                        },
                    )
                    state.apply_event(handled_ev)
                    continue
                if isinstance(res, Exception):
                    if first_exception is None:
                        first_exception = res
                    state.error = str(res)
                    fail_ev = await self._append_event(
                        run_id=state.run_id,
                        type="node_failed",
                        # 2.4e: error_type (class name only) lets read models tell security blocks
                        # (sink rule, pinned override, SSRF) from ordinary failures.
                        data={"node_id": nid, "error": str(res), "error_type": type(res).__name__},
                    )
                    state.apply_event(fail_ev)

            # Save progress snapshot
            await self._save_checkpoint(state)

            if state.status == RunStatus.WAITING:
                await self._update_run_status(state, RunStatus.WAITING)
                return state

            if state.error:
                ev = await self._append_event(
                    run_id=state.run_id,
                    type="run_failed",
                    data={"error": state.error},
                )
                state.apply_event(ev)
                await self._update_run_status(state, RunStatus.FAILED, error=state.error)
                if raise_on_error and first_exception:
                    raise first_exception
                return state

    async def _agent_tool_catalog(self, state: FlowRunState, node_id: str, node: NodeDefinition) -> tuple[ToolCatalog, list[Any]]:
        """2.5a: the tool catalog for an agent node, failing closed before the agent runs if an MCP tool
        is not approved now or its hash differs from the one recorded when the flow was published."""
        from agentos.integrations.mcp.catalog import is_mcp_name

        names = list(node.config.get("tools", []) or [])
        if not any(is_mcp_name(n) for n in names):
            return BUILTIN_CATALOG, [e for e in (BUILTIN_CATALOG.try_resolve(n) for n in names) if e is not None]
        repo = getattr(self.storage, "mcp_servers", None)
        catalog = ToolCatalog(await repo.list() if repo is not None else [])
        entries = []
        for name in names:
            try:
                entry = catalog.resolve(name)
            except ToolLookupError as err:
                if not is_mcp_name(name):
                    continue  # unknown bare names: rejected by the proxy if the model calls them (as before)
                await self._append_event(run_id=state.run_id, type="tool_call_rejected", data={
                    "agent_node": node_id, "tool_name": err.name, "lookup": err.reason, "reason": f"{err} (fail closed)",
                })
                raise ValueError(f"{err} (fail closed)") from err
            if entry.is_mcp and self.expected_mcp_hashes is not None:
                published = self.expected_mcp_hashes.get(entry.name)
                if published != entry.sha256:
                    await self._append_event(run_id=state.run_id, type="mcp_tool_hash_mismatch", data={
                        "agent_node": node_id, "tool_name": entry.name,
                        "published_sha256": published, "current_sha256": entry.sha256,
                    })
                    raise ValueError(f"MCP tool {entry.name!r} differs from the version this flow was published with "
                                     f"(fail closed); publish the flow again after review")
            entries.append(entry)
        return catalog, entries

    async def _run_extraction(
        self, state: FlowRunState, node: NodeDefinition, inputs: dict[str, Any], effective_inbound: Label
    ) -> tuple[dict[str, Any], dict[str, Label]]:
        """2.5b quarantined extraction (design: docs/evidence/2.5b.md).

        One direct model call (never CrewAI: no tools, function calling, memory or agent loop); the router
        makes one attempt per provider and nothing feeds invalid output back. The raw output is never passed
        on or stored: events carry only its length and sha256. Any failure goes to ``on_invalid``.
        """
        cfg = node.config
        fields = cfg.get("fields") or []
        allowlists = self.policy.allowlists
        inbound = ex.shared_inbound(self.flow, node.id, state.node_output_labels, effective_inbound)
        labels = ex.extraction_output_labels(node.id, fields, inbound)

        value = inputs.get(cfg.get("input") or "text")
        text = value if isinstance(value, str) else ("" if value is None else json.dumps(value, default=str))
        messages, truncated, input_chars = ex.build_messages(cfg, text, allowlists)
        provider: str | None = None
        model: str | None = None
        raw: Any = None
        started = time.perf_counter()
        try:
            if value is None:
                raise ex.ExtractionRejected("missing_input")
            secret = inbound.confidentiality == Confidentiality.SECRET.value
            if self.custom_llm is not None:
                # Test double / injected model: it must declare itself local for SECRET input (T-13).
                if secret and not getattr(self.custom_llm, "is_local", False):
                    raise ex.ExtractionRejected("model_refused")
                provider, model = "custom", str(getattr(self.custom_llm, "model", "custom"))
                raw = await asyncio.to_thread(self.custom_llm.call, messages)
            elif os.environ.get("AGENTOS_MOCK_LLM") == "1":
                provider, model = "mock", "mock-extraction"
                raw = ex.mock_output(cfg, allowlists)
            else:
                records: list[dict[str, Any]] = []
                guard = await self._usage_guard(state)
                router = self._router_llm(state, node, inbound, asyncio.get_running_loop(), extra_on_call=records.append,
                                          guard=guard)
                try:
                    raw = await asyncio.to_thread(router.call, messages, None)
                except (RunLimitExceeded, BudgetExceeded):
                    raise  # 3.2: the run stops with that reason (never turned into defaults)
                except Exception:
                    raise ex.ExtractionRejected("model_refused" if secret else "model_failed") from None
                finally:
                    ok = next((r for r in reversed(records) if r.get("provider")), {})
                    provider, model = ok.get("provider"), ok.get("model")
            values = ex.parse_output(raw, cfg, allowlists)
        except ex.ExtractionRejected as rej:
            raw_len, raw_sha = ex.raw_digest(raw)
            use_defaults = cfg.get("on_invalid", "fail") == "default" and rej.reason not in ("missing_input",)
            await self._append_event(run_id=state.run_id, type="extraction_rejected", data={
                "node_id": node.id, "reason": rej.reason, "field": rej.field, "provider": provider, "model": model,
                "input_chars": input_chars, "truncated": truncated, "raw_len": raw_len, "raw_sha256": raw_sha,
                "used_defaults": use_defaults,
            })
            if not use_defaults:
                raise ex.ExtractionRejected(rej.reason, rej.field,
                                            f"Quarantined extraction {node.id!r} rejected the model output "
                                            f"({rej.reason}{', field ' + rej.field if rej.field else ''})") from None
            values = ex.defaults_or_raise(cfg, allowlists)
        else:
            raw_len, raw_sha = ex.raw_digest(raw)
            await self._append_event(run_id=state.run_id, type="extraction_completed", data={
                "node_id": node.id, "fields": values, "input_chars": input_chars, "truncated": truncated,
                "provider": provider, "model": model,
                "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                "raw_len": raw_len, "raw_sha256": raw_sha,
            })
        await self._append_event(run_id=state.run_id, type="declassified", data={
            "node_id": node.id, "kind": ex.NODE_TYPE, "fields": [f["name"] for f in fields],
            "source_sources": sorted(inbound.sources),
        })
        return values, labels

    def _knowledge(self) -> Any:
        if self._knowledge_svc is None:
            from agentos.integrations.knowledge.service import KnowledgeService

            self._knowledge_svc = KnowledgeService.for_storage(self.storage, usage=self.usage)
        return self._knowledge_svc

    def usage_hooks(self, state: FlowRunState, guard: Any, node_id: str, loop: Any) -> Any:
        """4.5: (before_attempt, on_record) for an embedding call made from a worker thread of this run: the run guard
        (limits, budgets) and the llm_call event + ledger, exactly like chat model calls."""
        run_id = state.run_id

        def on_record(record: dict[str, Any]) -> None:
            fut = asyncio.run_coroutine_threadsafe(
                self._record_llm_call(run_id, self._with_cost({**record, "node_id": node_id}), guard), loop)
            fut.result(timeout=10)

        return (guard.before_attempt if guard is not None else None), on_record

    async def _run_knowledge_search(self, state: FlowRunState, node: NodeDefinition, inputs: dict[str, Any],
                                    inbound: Label) -> tuple[dict[str, Any], dict[str, Label]]:
        """4.5: search one KB. The flow must be on the KB's allowlist NOW (also checked at publish); results are
        UNTRUSTED with the KB's level and kb/doc/chunk provenance (shared label function with the analyzer)."""
        from agentos.integrations.knowledge.labels import result_label
        from agentos.integrations.knowledge.service import KnowledgeAccessDenied, KnowledgeError

        svc = self._knowledge()
        kb_id = node.config.get("kb")
        try:
            kb = await svc.check_flow_access(kb_id, self.flow.id)
        except KnowledgeAccessDenied as e:
            await self._append_event(run_id=state.run_id, type="knowledge_access_denied", data={
                "node_id": node.id, "kb": str(kb_id)[:64], "reason": str(e)[:300]})
            raise
        from agentos.integrations.knowledge.service import coerce_query

        query = coerce_query(inputs.get("query")) or node.config.get("query")
        guard = await self._usage_guard(state)
        before, on_record = self.usage_hooks(state, guard, node.id, asyncio.get_running_loop())
        try:
            res = await svc.search(kb.id, query, node.config.get("top_k", 5), query_level=inbound.confidentiality,
                                   before_attempt=before, on_record=on_record)
        except KnowledgeError as e:
            raise ValueError(f"knowledge_search failed: {e}") from None
        lbl = result_label(kb.id, kb.confidentiality, node.id, res.chunk_ids, inbound=inbound)
        await self._append_event(run_id=state.run_id, type="knowledge_search", data={
            "node_id": node.id, "kb": kb.id, "results": len(res.results), "chunk_ids": res.chunk_ids,
            "mode_used": res.mode_used, "fallback_reason": res.fallback_reason,
            "flagged_results": sum(1 for r in res.results if r["flags"] or r["doc_flags"])})
        return {"results": res.results, "mode_used": res.mode_used}, {"results": lbl, "mode_used": lbl, "*": lbl}

    async def _usage_guard(self, state: FlowRunState) -> Any:
        """3.2: one RunGuard per run (run limits + budgets), seeded from the run's existing llm_call events."""
        guard = self._guards.get(state.run_id)
        if guard is None:
            from agentos.governance.usage.guard import RunGuard

            settings = await self.usage.get_settings()
            loop = asyncio.get_running_loop()
            run_id = state.run_id

            def emit(type_: str, data: dict[str, Any]) -> None:
                asyncio.run_coroutine_threadsafe(self._append_event(run_id=run_id, type=type_, data=data),
                                                 loop).result(timeout=10)

            guard = RunGuard(self.usage, run_id, self.flow.id, settings, loop=loop, emit=emit)
            guard.seed([e.get("data") or {} for e in state.event_history if e.get("type") == "llm_call"])
            self._guards[run_id] = guard
        return guard

    def _with_cost(self, record: dict[str, Any]) -> dict[str, Any]:
        """3.2: cost_usd + price_source on every llm_call record (unknown price -> null, never guessed)."""
        from agentos.governance.usage.ledger import today_utc
        from agentos.governance.usage.pricing import cost_usd

        out = dict(record)
        out["day"] = today_utc()
        if self.usage_source:
            out["source"] = self.usage_source
        if record.get("status") == "ok":
            price = self.usage.price(record.get("provider"), record.get("model"))
            out["cost_usd"] = cost_usd(price, int(record.get("prompt_tokens") or 0),
                                       int(record.get("completion_tokens") or 0))
            out["price_source"] = price.source
        else:
            out["cost_usd"] = 0.0  # no tokens were used: nothing to pay
            out["price_source"] = "no_tokens"
        return out

    async def _record_llm_call(self, run_id: str, record: dict[str, Any], guard: Any) -> None:
        """llm_call event, then the ledger (events are the source of truth; `agentos usage rebuild`), then the
        run guard's token count."""
        await self._append_event(run_id=run_id, type="llm_call", data=record)
        ledger = getattr(self.usage, "ledger", None)
        if ledger is not None:
            from agentos.governance.usage.ledger import increments

            try:
                await ledger.add(increments(record, self.flow.id, record.get("day")))
            except Exception as e:  # the event is written; a lagging ledger is rebuilt from events
                logging.getLogger(__name__).warning("usage ledger update failed: %s", type(e).__name__)
        if guard is not None:
            guard.after_record(record)

        # 3.6b: OTEL metrics and child model span
        try:
            from agentos.governance.telemetry import record_model_call
            provider = str(record.get("provider") or "unknown")
            model = str(record.get("model") or "unknown")
            latency = float(record.get("latency_ms") or 0.0)
            pt = int(record.get("prompt_tokens") or 0)
            ct = int(record.get("completion_tokens") or 0)
            cost = float(record.get("cost_usd") or 0.0)
            attempts = list(record.get("attempts") or [])
            is_ok = record.get("status") == "ok"
            record_model_call(
                provider=provider,
                model=model,
                duration_ms=latency,
                prompt_tokens=pt,
                completion_tokens=ct,
                cost_usd=cost,
                fallback_attempts=len(attempts),
                success=is_ok,
            )
            if hasattr(self, "_active_run_spans") and run_id in self._active_run_spans:
                mspan = self._active_run_spans[run_id].model_span(
                    provider=provider,
                    model=model,
                    node_id=str(record.get("node_id") or ""),
                )
                with mspan:
                    mspan.set_tokens(
                        prompt=pt,
                        completion=ct,
                        cost_usd=cost,
                        fallback_attempts=len(attempts),
                    )
        except Exception:
            pass

    def _router_llm(
        self, state: FlowRunState, node: NodeDefinition, inbound: Label, loop: Any,
        extra_on_call: Any | None = None, guard: Any | None = None,
    ) -> Any:
        """AgentOSRouterLLM for an agent/llm node. Called from the event loop; used from worker threads."""
        from agentos.integrations.llm.router_llm import AgentOSRouterLLM

        run_id = state.run_id

        def on_call(record: dict[str, Any]) -> None:
            if extra_on_call is not None:
                extra_on_call(record)
            fut = asyncio.run_coroutine_threadsafe(
                self._record_llm_call(run_id, self._with_cost(record), guard), loop
            )
            fut.result(timeout=10)

        def key_lookup(provider: str, env_name: str | None) -> str | None:
            if self.secret_resolver is None or not env_name:
                return None
            try:
                secret = self.secret_resolver(env_name)
                if asyncio.iscoroutine(secret):
                    return asyncio.run_coroutine_threadsafe(secret, loop).result(timeout=5)
                return secret
            except Exception:
                return None  # not in the vault: fall back to the environment

        return AgentOSRouterLLM(
            preferred_model=node.config.get("model") or node.config.get("llm"),
            key_lookup=key_lookup,
            on_call=on_call,
            # THREAT_MODEL T-13: secret-labelled input may only reach local providers.
            # 4.4 Data residency option: confidential data also goes to local models only.
            local_only=(
                inbound.confidentiality == Confidentiality.SECRET.value
                or (
                    is_confidential_local_only()
                    and inbound.confidentiality == Confidentiality.CONFIDENTIAL.value
                )
            ),
            node_id=node.id,
            guard=guard,
            # 6.1 (D9): company restrict_models rules narrow the chain further (never widen it)
            allowed_providers=allowed_model_providers(getattr(self.policy, "company_rules", None),
                                                      inbound.confidentiality, inbound),
        )

    _STARTED = (
        NodeState.RUNNING,
        NodeState.SUCCEEDED,
        NodeState.FAILED,
        NodeState.WAITING,
        NodeState.CANCELLED,
        NodeState.SKIPPED,
    )

    def _get_ready_nodes(self, state: FlowRunState) -> list[str]:
        """Return IDs of un-started nodes whose inbound edges are resolved and active.

        Unbranched edges are active once their source SUCCEEDED (pre-2.3 behaviour); 2.3 adds
        condition branches, on_error edges and merge modes (see control_nodes.readiness).
        """
        return [
            node_id
            for node_id in self.flow.nodes
            if state.node_states.get(node_id) not in self._STARTED
            and cn.readiness(self.flow, state, node_id) == "ready"
        ]

    async def _skip_dead_branches(self, state: FlowRunState) -> None:
        changed = True
        while changed:
            changed = False
            for node_id in self.flow.nodes:
                if state.node_states.get(node_id) in self._STARTED:
                    continue
                if cn.readiness(self.flow, state, node_id) == "skip":
                    ev = await self._append_event(run_id=state.run_id, type="node_skipped", data={"node_id": node_id})
                    state.apply_event(ev)
                    changed = True

    def _has_error_handler(self, node_id: str) -> bool:
        return any(e.source == node_id and e.branch == "on_error" for e in self.flow.edges)

    @staticmethod
    def _is_handleable(err: Exception) -> bool:
        # Security blocks and lease loss always stop the run; they are never routed to a handler.
        return not isinstance(err, (SinkRuleViolationError, SSRFBlockedError, FencingTokenError))

    def _destination_warnings(self, state: FlowRunState, approval_node: Any,
                              arguments: dict[str, Any]) -> list[dict[str, Any]]:
        """4.1b: every destination of the approved sink (recipient args, http url host) that has non-ASCII or
        look-alike characters, with its ASCII/punycode form. Approving such a card needs ``confirm_lookalike``."""
        from agentos.engine.flows.destinations import destination_kind, lookalike_warning, recipient_values
        from agentos.engine.flows.extraction import RECIPIENT_ARGS
        from agentos.engine.flows.net_guard import url_host

        approves = approval_node.config.get("approves", {}) or {}
        sink_id = approves.get("sink_node")
        sink = self.flow.nodes.get(sink_id) if sink_id else None
        if sink is None:
            return []
        dest_args = set(RECIPIENT_ARGS) | {"url"}
        values: list[tuple[str, Any]] = [(a, v) for a, v in (sink.pinned_args or {}).items() if a in dest_args]
        for edge in self.flow.edges:
            if edge.target != sink_id:
                continue
            for arg, fld in edge.arg_mapping.items():
                if arg not in dest_args:
                    continue
                if edge.source == approval_node.id:
                    values.append((arg, (arguments or {}).get(fld)))
                elif fld in (state.node_outputs.get(edge.source) or {}):
                    values.append((arg, state.node_outputs[edge.source][fld]))
        out: list[dict[str, Any]] = []
        for arg, value in values:
            for v in recipient_values(value):
                w = lookalike_warning(url_host(v) if arg == "url" else v, destination_kind(arg))
                if w:
                    out.append({"arg": arg, **w})
        return out

    async def _lookalike_confirmed(self, run_id: str, sink_id: str, value: Any) -> bool:
        """4.1b: True when an approval of this sink was decided WITH the look-alike confirmation for this value."""
        from agentos.engine.flows.destinations import recipient_values

        approvers = {nid for nid, n in self.flow.nodes.items() if n.type == "approval"
                     and (n.config.get("approves", {}) or {}).get("sink_node") == sink_id}
        wanted = recipient_values(value)
        if not approvers or not wanted:
            return False
        for e in await self.storage.events.list(run_id, after_seq=0):
            d = e.data or {}
            if e.type == "approval_decision" and d.get("node_id") in approvers and d.get("decision") is True \
                    and d.get("confirm_lookalike") is True:
                shown = {str(x) for x in (d.get("lookalike_values") or [])}
                if all(w in shown for w in wanted):
                    return True
        return False

    def _sink_call_preview(self, state: FlowRunState, approval_node: Any) -> dict[str, Any]:
        """Every argument of the sink an approval node approves, for the approval card (display only).

        - pinned args: value + the trusted label pinned values carry, marked ``pinned``;
        - args mapped from the approval node: ``via_approval`` (their exact values/labels are in ``arguments``);
        - args mapped from other nodes: current value + label, or ``pending`` if that node has not run.
        """
        approves = approval_node.config.get("approves", {}) or {}
        sink_id = approves.get("sink_node")
        sink = self.flow.nodes.get(sink_id) if sink_id else None
        if sink is None:
            return {}
        preview: dict[str, Any] = {}
        for name, value in (sink.pinned_args or {}).items():
            preview[name] = {"value": value, "pinned": True, "label": Label.trusted(sources={sink_id}).model_dump(mode="json")}
        for edge in self.flow.edges:
            if edge.target != sink_id:
                continue
            for arg, field in edge.arg_mapping.items():
                if arg in preview:
                    continue
                if edge.source == approval_node.id:
                    preview[arg] = {"via_approval": True}
                    continue
                outputs = state.node_outputs.get(edge.source)
                if outputs is None or field not in outputs:
                    preview[arg] = {"pending": True, "source": edge.source}
                    continue
                lbl = state.node_output_labels.get(edge.source, {}).get(field)
                preview[arg] = {"value": outputs[field], "source": edge.source,
                                "label": lbl.model_dump(mode="json") if lbl else None}
        return preview

    async def _execute_single_node(self, state: FlowRunState, node_id: str) -> None:
        """Execute a single node within its configured timeout and record events."""
        node = self.flow.nodes[node_id]
        spec = BUILTIN_NODE_SPECS.get(node.type) or NodeSpec(type=node.type)

        # Collect inbound arguments and labels from upstream outputs
        inbound_args: dict[str, Any] = {}
        inbound_labels: dict[str, Label] = {}

        inbound_edges = [e for e in self.flow.edges if e.target == node_id]
        for edge in inbound_edges:
            src_outputs = state.node_outputs.get(edge.source, {})
            src_labels = state.node_output_labels.get(edge.source, {})
            for target_arg, src_field in edge.arg_mapping.items():
                if src_field in src_outputs:
                    inbound_args[target_arg] = src_outputs[src_field]
                if src_field in src_labels:
                    inbound_labels[target_arg] = src_labels[src_field]

        # For entrypoint, use run inputs if not mapped
        if node_id == self.flow.entrypoint:
            run_init_event = next(
                (e for e in state.event_history if e.get("type") == "run_started"), None
            )
            trigger_type = (run_init_event or {}).get("data", {}).get("trigger")
            # Runtime: entry-node inputs are UNTRUSTED for every trigger by default.
            # Allowlist: only trigger == "cron" may be trusted (inputs come from stored schedule config).
            # Unknown or missing trigger -> untrusted. Pinned args stay trusted.
            if trigger_type == "cron":
                init_lbl = Label.trusted(sources={node_id})
            else:
                init_lbl = Label.untrusted(sources={node_id})

            sub_labels = (run_init_event or {}).get("data", {}).get("input_labels")
            if trigger_type == "subflow" and isinstance(sub_labels, dict) and not inbound_args:
                # 2.3: a subflow keeps the labels of the values its parent passed in.
                raw_inputs = (run_init_event or {}).get("data", {}).get("inputs", {}) or {}
                inbound_args = dict(raw_inputs)
                parent = {k: Label.model_validate(v) for k, v in sub_labels.items()}
                fallback = Label.join_all(list(parent.values()), default=init_lbl)
                inbound_labels = {k: parent.get(k, fallback) for k in inbound_args}
                inbound_labels["*"] = fallback
                inbound_labels["payload"] = fallback
            elif not inbound_args:
                raw_inputs = (run_init_event or {}).get("data", {}).get("inputs", {})
                inbound_args = dict(raw_inputs) if isinstance(raw_inputs, dict) else {"payload": raw_inputs}
                inbound_labels = {"*": init_lbl, "payload": init_lbl}
                for k in inbound_args.keys():
                    inbound_labels[k] = init_lbl
                # 6.2 (D6): run inputs that carry PII join the PII label (recorded on run_started)
                input_pii = (run_init_event or {}).get("data", {}).get("input_pii") or {}
                pii_pol = getattr(self.storage, "pii_policy", None)
                if input_pii and pii_pol is not None:
                    for k, types in input_pii.items():
                        extra = pii_pol.label_for(types)
                        if extra is not None and k in inbound_labels:
                            inbound_labels[k] = inbound_labels[k].join(extra)
                    all_extra = pii_pol.label_for({t for ts in input_pii.values() for t in ts})
                    inbound_labels["*"] = inbound_labels["*"].join(all_extra)
                    inbound_labels["payload"] = inbound_labels["payload"].join(all_extra)
            else:
                inbound_labels.setdefault("*", init_lbl)
                inbound_labels.setdefault("payload", init_lbl)

        # Apply author pinned arguments
        for k, v in node.pinned_args.items():
            if not k.startswith(f"{node.type}."):
                inbound_args[k] = v
                inbound_labels[k] = Label.trusted(sources={node_id})

        # 2.3: control-dependency label (join of deciding predicates), recorded for provenance
        control_lbl = cn.runtime_control_label(self._scopes, state, node_id)
        start_data: dict[str, Any] = {
            "node_id": node_id,
            "inputs": inbound_args,
            "input_labels": {k: v.model_dump(mode="json") for k, v in inbound_labels.items()},
        }
        if control_lbl is not None:
            start_data["control_label"] = control_lbl.model_dump(mode="json")
        self._control_labels[node_id] = control_lbl  # read by _dispatch_node (signature kept stable)
        start_ev = await self._append_event(
            run_id=state.run_id,
            type="node_started",
            data=start_data,
        )
        state.apply_event(start_ev)

        missing = review.missing_inputs(self.flow, node_id, state.node_outputs)
        if missing:
            arg, src, fld = missing[0]
            raise review.MissingStepOutputError(
                f"Step {node_id!r} needs {fld!r} from step {src!r} (input {arg!r}), but {src!r} was interrupted and "
                f"accepted without an answer. The run stops here; nothing was sent by {node_id!r}.")

        # Timeout configuration
        timeout = node.config.get("timeout_seconds") or spec.timeout_seconds

        t_node_start = time.perf_counter()
        node_span = None
        if hasattr(self, "_active_run_spans") and state.run_id in self._active_run_spans:
            node_span = self._active_run_spans[state.run_id].node_span(node_id, node.type)
            node_span.__enter__()
        try:
            if timeout and timeout > 0:
                await asyncio.wait_for(
                    self._dispatch_node(state, node, spec, inbound_args, inbound_labels),
                    timeout=timeout,
                )
            else:
                await self._dispatch_node(state, node, spec, inbound_args, inbound_labels)
            state.node_durations_ms[node_id] = (time.perf_counter() - t_node_start) * 1000.0
            if node_span:
                node_span.__exit__(None, None, None)
                node_span = None
        except Exception as exc:
            state.node_durations_ms[node_id] = (time.perf_counter() - t_node_start) * 1000.0
            if node_span:
                node_span.__exit__(type(exc), exc, exc.__traceback__)
                node_span = None
            if isinstance(exc, asyncio.TimeoutError):
                if self._has_error_handler(node_id):
                    raise  # the execution loop records it as a handled failure
                fail_ev = await self._append_event(
                    run_id=state.run_id,
                    type="node_failed",
                    data={
                        "node_id": node_id,
                        "error": f"Node {node_id!r} timed out after {timeout}s",
                    },
                )
                state.apply_event(fail_ev)
            raise

    async def _dispatch_node(
        self,
        state: FlowRunState,
        node: NodeDefinition,
        spec: NodeSpec,
        inputs: dict[str, Any],
        input_labels: dict[str, Label],
    ) -> None:
        """Dispatch execution based on node type."""
        node_id = node.id
        control_label = self._control_labels.get(node_id)
        effective_inbound = Label.join_all(list(input_labels.values()), default=Label.trusted())

        # 2.3 node catalog (dispatched before the generic sink branch)
        if node.type in ("condition", "merge", "error_handler", "subflow", "http_request"):
            if node.type == "condition":
                outputs, labels = cn.run_condition(self.flow, state, node, effective_inbound)
            elif node.type == "merge":
                outputs, labels = cn.run_merge(self.flow, state, node)
            elif node.type == "error_handler":
                outputs, labels = cn.run_error_handler(self.flow, state, node)
            elif node.type == "subflow":
                outputs, labels = await cn.run_subflow(self, state, node, inputs, input_labels)
            else:
                outputs, labels = await cn.run_http_request(self, state, node, inputs, input_labels, control_label)
                if outputs is None:
                    return  # 6.1: parked at the sink by a company rule (node_waiting already written)
            ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": outputs,
                    "output_labels": {k: v.model_dump(mode="json") for k, v in labels.items()},
                },
            )
            state.apply_event(ev)
            return

        if node.type == "wait":
            delay = float(node.config.get("delay_seconds", 0))
            resume_at = self.clock() + delay
            wait_ev = await self._append_event(
                run_id=state.run_id,
                type="node_waiting",
                data={"node_id": node_id, "reason": "timer", "resume_at": resume_at, "delay_seconds": delay},
            )
            state.apply_event(wait_ev)
            run_wait_ev = await self._append_event(
                run_id=state.run_id, type="run_waiting", data={"node_id": node_id, "reason": "timer"}
            )
            state.apply_event(run_wait_ev)
            await self._update_run_status(state, RunStatus.WAITING, resume_at=resume_at)
            return

        # 2.3: destructive sinks require a trusted control dependency (shared rule code)
        cn.check_control(
            node_id, spec.side_effect, control_label,
            approval_gated=ex.is_approval_gated(self.flow, node_id), policy=self.policy,
        )

        # 1. Trigger nodes (webhook_trigger, manual_trigger)
        if node.type in ("webhook_trigger", "manual_trigger", "inbox_trigger"):
            out_label = Label.untrusted(sources={node_id})
            if node.type == "inbox_trigger":
                # 5.1 (D7): email content is attacker-controlled; confidentiality = join(pinned, connection's level)
                from agentos.integrations.oauth.inbox import inbox_confidentiality

                conf = await inbox_confidentiality(self.storage, node.config or {})
                out_label = Label.untrusted(confidentiality=conf, sources={node_id})
            outputs = {"payload": inputs, "headers": {}}
            labels = {"payload": out_label, "headers": out_label, "*": out_label}
            ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": outputs,
                    "output_labels": {k: v.model_dump(mode="json") for k, v in labels.items()},
                },
            )
            state.apply_event(ev)
            return

        # 1b. 6.2 (D7) redact: declassifies ONLY the redacted PII types (agentos/security/pii/redact.py)
        if node.type == "redact":
            outputs, labels = await self._run_redact(state, node, inputs, input_labels, effective_inbound)
            ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": outputs,
                    "output_labels": {k: v.model_dump(mode="json") for k, v in labels.items()},
                },
            )
            state.apply_event(ev)
            return

        # 2. Validator node (Requirement 3: outputs constrained value, never original text)
        if node.type == "validator":
            # 2.5b hardening: shared inbound + shared labels (identical to publish); fail closed with an event
            inbound = ex.shared_inbound(self.flow, node_id, state.node_output_labels, effective_inbound)
            try:
                outputs, _ = execute_validator_runtime(node, inputs, self.policy, inbound)
            except ex.ExtractionRejected as rej:
                await self._append_event(run_id=state.run_id, type="validator_rejected", data={
                    "node_id": node_id, "reason": rej.reason, "field": rej.field,
                    "field_type": node.config.get("field_type"), "declassified": False,
                })
                if rej.reason == "invalid_config":
                    raise ex.ExtractionRejected(rej.reason, rej.field, (
                        f"Validator {node_id!r} cannot declassify (fail closed, nothing declassified): {rej}"
                    )) from None
                raise ex.ExtractionRejected(rej.reason, rej.field, (
                    f"Validator {node_id!r} rejected its input ({rej.reason}"
                    f"{', field ' + rej.field if rej.field else ''})"
                )) from None
            labels = ex.validator_output_labels(node_id, node.config, inbound, self.policy.allowlists)
            await self._append_event(run_id=state.run_id, type="declassified", data={
                "node_id": node_id, "kind": "validator", "fields": [node.config.get("field", "data")],
                "field_type": ex.validator_type(node.config), "source_sources": sorted(inbound.sources),
            })
            ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": outputs,
                    "output_labels": {k: v.model_dump(mode="json") for k, v in labels.items()},
                },
            )
            state.apply_event(ev)
            return

        # 2a. 3.1 calculator: safe arithmetic; the result is untrusted (tool output) with the input's
        #     confidentiality (same label rule as the analyzer: calculator_output_labels)
        if node.type == "calculator":
            from agentos.engine.flows.calculator import evaluate

            inbound = ex.shared_inbound(self.flow, node_id, state.node_output_labels, effective_inbound)
            outputs = {"result": evaluate(inputs.get("expression"))}
            labels = calculator_output_labels(node_id, inbound)
            ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": outputs,
                    "output_labels": {k: v.model_dump(mode="json") for k, v in labels.items()},
                },
            )
            state.apply_event(ev)
            return

        # 2a'. 4.5 knowledge_search: allowlist checked now; results UNTRUSTED with the KB's level
        if node.type == "knowledge_search":
            outputs, labels = await self._run_knowledge_search(state, node, inputs, effective_inbound)
            ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": outputs,
                    "output_labels": {k: v.model_dump(mode="json") for k, v in labels.items()},
                },
            )
            state.apply_event(ev)
            return

        # 2b. 2.5b quarantined extraction: one direct model call, strict parse, validated values only
        if node.type == "quarantined_extraction":
            outputs, labels = await self._run_extraction(state, node, inputs, effective_inbound)
            ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": outputs,
                    "output_labels": {k: v.model_dump(mode="json") for k, v in labels.items()},
                },
            )
            state.apply_event(ev)
            return

        # 3. Approval node (Requirement 7: pauses run, persists state, frees task)
        if node.type == "approval":
            wait_ev = await self._append_event(
                run_id=state.run_id,
                type="node_waiting",
                data={
                    "node_id": node_id,
                    "prompt": node.config.get("prompt", "Approval required"),
                    "approves": node.config.get("approves", {}),
                    "arguments": inputs,
                    # 2.4d-fix: display only. The approved sink's full call (pinned args, args from
                    # other nodes) so the approver sees every argument. Labels and decisions unchanged.
                    "sink_args": self._sink_call_preview(state, node),
                    # 4.1b: destinations with non-ASCII / look-alike characters (red warning + extra confirmation)
                    "destination_warnings": self._destination_warnings(state, node, inputs),
                    # 6.1 Part B: two-person approval (distinct users; decide() counts the votes per wait)
                    **required_approvers_of(node.config or {}),
                    "args_hash": args_hash(node_id, inputs),
                },
            )
            state.apply_event(wait_ev)
            run_wait_ev = await self._append_event(
                run_id=state.run_id,
                type="run_waiting",
                data={"node_id": node_id},
            )
            state.apply_event(run_wait_ev)
            return

        # 4. Direct Sink Node (e.g. send_email)
        if spec.side_effect in (
            SideEffectClass.EXTERNAL_SEND,
            SideEffectClass.DESTRUCTIVE,
            SideEffectClass.WRITE,
        ):
            # 6.2 (D7): optional automatic redaction of the data reaching this sink (pinned args are config, kept)
            if (node.config or {}).get("auto_redact"):
                inputs, input_labels = await self._auto_redact(state, node, inputs, input_labels, effective_inbound)
                effective_inbound = Label.join_all(list(input_labels.values()), default=Label.trusted())

            # Check IFC rules on inbound arguments
            for arg_name, rule in spec.sink_rules.items():
                is_pinned = arg_name in node.pinned_args
                if rule.only_when_present and not is_pinned and arg_name not in (inputs or {}):
                    continue  # 5.7a F01: the call does not carry this argument, so no data reaches the sink
                arriving_lbl = (
                    Label.trusted(sources={node_id})
                    if is_pinned
                    else input_labels.get(arg_name, effective_inbound)
                )

                # Part 0.a: is_approved requires explicit edge mapping from approval node
                is_approved = False
                for edge in self.flow.edges:
                    if edge.target == node_id and arg_name in edge.arg_mapping:
                        src_node = self.flow.nodes.get(edge.source)
                        if src_node and src_node.type == "approval":
                            app_cfg = src_node.config.get("approves", {})
                            if (
                                app_cfg.get("sink_node") == node_id
                                and arg_name in app_cfg.get("args", [])
                            ):
                                is_approved = True
                                break

                to_val = inputs.get(spec.recipient_arg)
                confirmed = (spec.side_effect == SideEffectClass.EXTERNAL_SEND and arg_name == spec.recipient_arg
                             and await self._lookalike_confirmed(state.run_id, node_id, to_val))
                violations = evaluate_sink_argument_rule(
                    node_id=node_id,
                    spec=spec,
                    arg_name=arg_name,
                    rule=rule,
                    arriving_label=arriving_lbl,
                    effective_inbound_label=effective_inbound,
                    is_pinned=is_pinned,
                    is_approved=is_approved,
                    pinned_to_val=to_val,
                    policy=self.policy,
                    path=[node_id],
                    approval_gated=ex.is_approval_gated(self.flow, node_id),
                    lookalike_confirmed=confirmed,
                )
                if violations:
                    raise SinkRuleViolationError(violations[0])

            # 6.1: company rules (stricter only), same evaluator as the publish check. Not re-run for a sink whose
            # intent is already written (crash recovery of a send that passed the gate).
            if node_id not in state.pending_sink_intents:
                call = SinkCall(node_id=node_id, sink_type=node.type, side_effect=spec.side_effect.value,
                                label=Label.join_all(list(input_labels.values()) + [effective_inbound]),
                                args=dict(inputs or {}))
                if await self._company_gate(state, call):
                    return

            # Requirement 6: sink_intent -> transport(idempotency_key) -> sink_committed
            # If a crash occurred after sink_intent was written, reuse the exact idempotency key
            if node_id in state.pending_sink_intents:
                idempotency_key = state.pending_sink_intents[node_id]
            else:
                idempotency_key = f"{state.run_id}:{node_id}:{state.last_seq + 1}"

            transport = self.transport_registry.get(node.type) or MockTransport()
            if idempotency_key in state.committed_sinks:
                # Deduplicate on replay
                transport_result = {"status": "deduplicated", "idempotency_key": idempotency_key}
            else:
                # 3.3: a real channel checks its arguments (header injection, sizes, From) BEFORE the intent
                if node_id not in state.pending_sink_intents and hasattr(transport, "avalidate"):
                    await transport.avalidate(inputs)
                if node_id not in state.pending_sink_intents:
                    intent_ev = await self._append_event(
                        run_id=state.run_id,
                        type="sink_intent",
                        data={
                            "sink_node": node_id,
                            "idempotency_key": idempotency_key,
                            "args": inputs,
                        },
                    )
                    state.apply_event(intent_ev)

                # Requirement 1: Fencing check before transport invocation
                self._check_fencing(state.run_id)
                transport_result = await transport_send(transport, idempotency_key, inputs)

                commit_ev = await self._append_event(
                    run_id=state.run_id,
                    type="sink_committed",
                    data={
                        "sink_node": node_id,
                        "idempotency_key": idempotency_key,
                        "result": transport_result,
                    },
                )
                state.apply_event(commit_ev)

            succ_ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": transport_result,
                    "output_labels": {"*": Label.trusted(sources={node_id}).model_dump(mode="json")},
                },
            )
            state.apply_event(succ_ev)
            return

        # 5. Agent Node (CrewAI execution mediated through Tool Proxy)
        if node.type == "agent":
            loop = asyncio.get_running_loop()
            catalog, entries = await self._agent_tool_catalog(state, node_id, node)
            # 4.5: an agent that may read a KB uses, from the start, a model allowed for the most restrictive level it
            # can read (T-13 / 4.4 residency): the context may turn secret mid-run, the model choice must not lag.
            model_inbound = effective_inbound
            if "knowledge_search" in (node.config.get("tools") or []):
                from agentos.integrations.knowledge.labels import pinned_kb

                kb_level = await self._knowledge().bound_level(self.flow.id, pinned_kb(node.pinned_args))
                model_inbound = effective_inbound.join(Label.untrusted(confidentiality=kb_level))
            proxy = AgentOSToolProxy(
                run_id=state.run_id,
                agent_node_id=node_id,
                storage=self.storage,
                policy=self.policy,
                pinned_args=node.pinned_args,
                # 2.5a: same rule as the static analyzer: an unreplaced MCP description makes the context
                # untrusted from the start (the model has read server-controlled text)
                agent_input_label=agent_initial_context(effective_inbound, entries),
                transport_registry=self.transport_registry,
                loop=loop,
                track_labels=self.track_labels,
                lease_id=self.lease_id,
                fencing_checker=self.fencing_checker,
                tool_catalog=catalog,
                mcp_manager=self.mcp_manager,
                sandbox=self.sandbox,
                usage_guard=await self._usage_guard(state),
                run_span=self._active_run_spans.get(state.run_id) if hasattr(self, "_active_run_spans") else None,
                knowledge=self._knowledge() if "knowledge_search" in (node.config.get("tools") or []) else None,
                flow_id=self.flow.id,
                usage_hooks=lambda guard, _loop=loop: self.usage_hooks(state, guard, node_id, _loop),
                # Research P1 (per_value mode only reads it): the agent's inputs whose own label is trusted
                # (trusted trigger/config values and outputs of declassification nodes)
                trusted_values=[
                    (f"input:{k}", v) for k, v in (inputs or {}).items()
                    if input_labels.get(k, effective_inbound).integrity == "trusted"
                ],
            )
            proxy.company_clock = self.company_now  # 6.1: time windows use the engine's (injectable) clock

            # Wrap tools
            tools = node.config.get("tools", [])
            wrapped_tools = [proxy.create_wrapped_tool(t) for t in tools]

            # Execute CrewAI in asyncio.to_thread
            # Documented: Python OS threads cannot be interrupted upon cancellation.
            # Cancellation marks the node CANCELLED and halts subsequent scheduling.
            task_desc_val = inputs.get("task", inputs.get("context", "Execute assigned task"))
            if isinstance(task_desc_val, (dict, list)):
                task_desc = json.dumps(task_desc_val)
            else:
                task_desc = str(task_desc_val)
            # 2.3: per-node model choice (validated against enabled providers on save/publish)
            # 2.4c: real models through AgentOSRouterLLM (fallback chain, llm_call events, T-13).
            # 3.4 Part 0a: ALWAYS the router (never a raw model name handed to CrewAI, which would build its own
            # provider client). In MOCK mode the router answers with the offline scripted model. Only an injected
            # custom LLM (tests / use cases) replaces it.
            if self.custom_llm is not None:
                llm_to_use = self.custom_llm
            else:
                agent_guard = await self._usage_guard(state)
                llm_to_use = self._router_llm(state, node, model_inbound, loop, guard=agent_guard)

            def _run_crewai() -> str:
                from crewai.agent.core import Agent
                from crewai.task import Task

                agent = Agent(
                    role=node.config.get("role", "Assistant"),
                    goal=node.config.get("goal", "Accomplish task"),
                    backstory=node.config.get("backstory", "AgentOS Worker"),
                    tools=wrapped_tools,
                    llm=llm_to_use,
                    verbose=node.config.get("verbose", False),
                    cache=False,  # Enforce cache disabled
                )

                def no_more_retries() -> None:
                    # CrewAI runs the whole task again (max_retry_limit times) when a model call raises. After a send
                    # that could send a second, reworded message, so the failure ends this attempt instead.
                    agent.max_retry_limit = 0

                proxy.on_sink_attempt = no_more_retries
                task = Task(description=task_desc, expected_output="Result", agent=agent)
                return str(agent.execute_task(task))

            agent_result = await asyncio.to_thread(_run_crewai)
            guard_now = self._guards.get(state.run_id)
            if guard_now is not None and guard_now.tripped is not None:
                raise guard_now.tripped  # 3.2: even if the agent framework swallowed the refusal

            out_lbl = proxy.agent_context_label
            succ_ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": {"output": agent_result},
                    "output_labels": {
                        "output": out_lbl.model_dump(mode="json"),
                        "*": out_lbl.model_dump(mode="json"),
                    },
                },
            )
            state.apply_event(succ_ev)
            return

        # 6. LLM Node
        if node.type == "llm":
            prompt = inputs.get("prompt", "")
            # R1c: one message list for both paths (custom_llm used to get a raw non-string prompt, no system_prompt)
            messages = [{"role": "user", "content": prompt if isinstance(prompt, str) else json.dumps(prompt)}]
            if node.config.get("system_prompt"):
                messages.insert(0, {"role": "system", "content": str(node.config["system_prompt"])})
            if self.custom_llm and hasattr(self.custom_llm, "call"):
                completion = str(self.custom_llm.call(messages))
            else:
                # 2.4c: call through the provider chain (runs in a thread; events via the loop).
                # 3.4 Part 0a: also in MOCK mode, where the router answers with the offline scripted model.
                router_llm = self._router_llm(state, node, effective_inbound, asyncio.get_running_loop(),
                                              guard=await self._usage_guard(state))
                completion = await asyncio.to_thread(router_llm.call, messages)

            out_lbl = effective_inbound
            succ_ev = await self._append_event(
                run_id=state.run_id,
                type="node_succeeded",
                data={
                    "node_id": node_id,
                    "outputs": {"completion": completion},
                    "output_labels": {
                        "completion": out_lbl.model_dump(mode="json"),
                        "*": out_lbl.model_dump(mode="json"),
                    },
                },
            )
            state.apply_event(succ_ev)
            return

        # Default fallback
        succ_ev = await self._append_event(
            run_id=state.run_id,
            type="node_succeeded",
            data={
                "node_id": node_id,
                "outputs": inputs,
                "output_labels": {"*": effective_inbound.model_dump(mode="json")},
            },
        )
        state.apply_event(succ_ev)

    async def _update_run_status(
        self,
        state: FlowRunState,
        status: RunStatus,
        error: str | None = None,
        resume_at: Any = "unchanged",
    ) -> None:
        """Update run record in storage."""
        self._check_fencing(state.run_id)
        state.status = status
        record = await self.storage.runs.get(state.run_id)
        if record:
            record.status = status.value
            record.error = error
            if resume_at != "unchanged":
                record.resume_at = resume_at
            record.outputs = state.node_outputs
            record.current_lease_id = self.lease_id
            if hasattr(self, "_active_run_spans") and state.run_id in self._active_run_spans:
                span = self._active_run_spans[state.run_id]
                if span.trace_id and not record.trace_id:
                    record.trace_id = span.trace_id
            await self.storage.runs.put(record)
            record.outputs = state.node_outputs
            await self.storage.runs.put(record)
        # 3.6b: OTEL metrics and close span if run reached terminal status
        try:
            from agentos.governance.telemetry import record_run_status
            if status in (RunStatus.SUCCEEDED, RunStatus.FAILED, RunStatus.CANCELLED):
                record_run_status(status.value)
                if hasattr(self, "_active_run_spans") and state.run_id in self._active_run_spans:
                    span = self._active_run_spans.pop(state.run_id, None)
                    if span:
                        span.set_status(status.value)
                        span.__exit__(None, None, None)
        except Exception:
            pass
        # 3.5: the run's sandbox workspace is deleted when the run ends (a WAITING run keeps it)
        if self.sandbox is not None and status in (RunStatus.SUCCEEDED, RunStatus.FAILED, RunStatus.CANCELLED):
            self.sandbox.cleanup_run(state.run_id)
        # 3.6a: evaluate review queue sampling when run completes
        if status in (RunStatus.SUCCEEDED, RunStatus.FAILED):
            try:
                await self._maybe_sample_for_review(state, status)
            except Exception as _exc:
                # Part 0c (3.6b): emit a "review_sampling_failed" event (error class only, no data) so the
                # failure is visible in the event log. The run itself is never affected.
                _exc_class = type(_exc).__name__
                try:
                    await self._append_event(
                        run_id=state.run_id,
                        type="review_sampling_failed",
                        data={"error_class": _exc_class},
                    )
                except Exception:
                    # If we can't even record the event, log it at WARNING but never raise.
                    logger.warning(
                        "review_sampling_failed (%s) and could not record event for run %s",
                        _exc_class,
                        state.run_id,
                    )

    async def _maybe_sample_for_review(self, state: FlowRunState, status: RunStatus) -> None:
        if not getattr(self, "storage", None) or not getattr(self, "flow", None):
            return
        from agentos.builder.flowtests.guard import is_test_run

        if is_test_run(await self.storage.runs.get(state.run_id)):
            return  # 4.2: test runs are never sampled for review
        from agentos.governance.review.models import ReviewItem
        from agentos.governance.review.store import review_store_for

        review_store = review_store_for(self.storage)
        config = await review_store.get_sampling_config(self.flow.id)
        if config.mode == "off":
            return

        should_queue = False
        if config.mode == "all":
            if status == RunStatus.SUCCEEDED:
                should_queue = True
        elif config.mode == "percentage":
            import random
            should_queue = random.randint(1, 100) <= config.percentage
        elif config.mode == "rules":
            events = await self.storage.events.list(state.run_id, after_seq=0)
            event_types = {e.type for e in events}
            event_datas = [e.data or {} for e in events]

            for rule in config.rules:
                if rule == "failed" and status == RunStatus.FAILED:
                    should_queue = True
                    break
                elif rule == "fallback_used":
                    if bool(getattr(state, "handled_failures", None)):
                        should_queue = True
                        break
                    if any(len(d.get("attempts", [])) > 0 for d in event_datas if d.get("attempts")):
                        should_queue = True
                        break
                elif rule == "rejected_input":
                    if "extraction_rejected" in event_types or "validator_rejected" in event_types:
                        should_queue = True
                        break
                elif rule == "approval_rejected":
                    if "approval_rejected" in event_types or getattr(state, "error", None) == "rejected_by_operator":
                        should_queue = True
                        break
                elif rule == "sink_blocked":
                    if "tool_call_rejected" in event_types or "sink_rule_violated" in event_types:
                        should_queue = True
                        break
                    err_msg = str(getattr(state, "error", "") or "")
                    if "SinkRuleViolationError" in err_msg or ("sink" in err_msg.lower() and "violat" in err_msg.lower()):
                        should_queue = True
                        break

        if not should_queue:
            return

        target_nodes = []
        if config.nodes and config.nodes != ["*"] and config.nodes != ["__final__"]:
            target_nodes = [nid for nid in config.nodes if nid in self.flow.nodes]
        else:
            targets = [nid for nid in self.flow.nodes if not any(e.source == nid for e in self.flow.edges)]
            if targets:
                target_nodes = targets
            elif state.node_outputs:
                target_nodes = [list(state.node_outputs.keys())[-1]]

        if not target_nodes and self.flow.entrypoint:
            target_nodes = [self.flow.entrypoint]

        flow_ver = getattr(self.flow, "version", 1)
        for nid in target_nodes:
            lbl_dict = state.node_output_labels.get(nid, {})
            label_names = set()
            for k, lbl in lbl_dict.items():
                if getattr(lbl, "integrity", None) == "untrusted":
                    label_names.add("UNTRUSTED")
                if getattr(lbl, "confidentiality", None) == "secret":
                    label_names.add("SECRET")
                elif getattr(lbl, "confidentiality", None) == "confidential":
                    label_names.add("CONFIDENTIAL")

            in_lbls = {
                k: {
                    "confidentiality": getattr(lbl, "confidentiality", "public"),
                    "integrity": getattr(lbl, "integrity", "untrusted"),
                    "sources": getattr(lbl, "sources", []),
                }
                for k, lbl in state.node_input_labels.get(nid, {}).items()
            }
            out_lbls = {
                k: {
                    "confidentiality": getattr(lbl, "confidentiality", "public"),
                    "integrity": getattr(lbl, "integrity", "untrusted"),
                    "sources": getattr(lbl, "sources", []),
                }
                for k, lbl in state.node_output_labels.get(nid, {}).items()
            }

            item = ReviewItem(
                run_id=state.run_id,
                flow_id=self.flow.id,
                flow_version=flow_ver,
                node_id=nid,
                status="pending",
                inputs=state.node_inputs.get(nid) or {},
                input_labels=in_lbls,
                outputs=state.node_outputs.get(nid) or {},
                output_labels=out_lbls,
                input_data=state.node_inputs.get(nid),
                output_data=state.node_outputs.get(nid),
                labels=sorted(label_names),
            )
            await review_store.put_item(await self._pii_tokenized_review_item(item))

    async def _pii_tokenized_review_item(self, item: Any) -> Any:
        """6.2 (D2): a sampled review item holds node data; detected PII in it is stored as storage tokens, the same
        view reviewers get of the run's events (found by the canary sweep)."""
        from agentos.security.pii.events import tokenize_value
        from agentos.security.pii.tokens import pii_vault_for

        vault, pol = pii_vault_for(self.storage), self._pii_policy()
        upd = {}
        for field in ("inputs", "outputs", "input_data", "output_data"):
            val = getattr(item, field, None)
            if val:
                upd[field] = await tokenize_value(val, pol, vault)
        return item.model_copy(update=upd) if upd else item

    async def _save_checkpoint(self, state: FlowRunState) -> None:
        """Save optional snapshot checkpoint verified against current event seq."""
        await self.storage.checkpoints.save_checkpoint(
            mission_id=state.run_id,
            task_index=state.last_seq,
            state=state.to_snapshot_dict(),
        )
