"""
Flow management and run endpoints (/api/v2/flows).
CRUD, publish gate, version history, execution enqueue, events stream/poll, and approval.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import uuid
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from agentos.engine.flows.engine import FlowEngine
from agentos.engine.flows.models import FlowDefinition, InvalidFlowConfigError
from agentos.engine.flows.policy import SecurityPolicy
from agentos.engine.flows.state import RunStatus
from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer
from agentos.storage.models import EventRecord, FlowRecord, RunRecord
from agentos.storage.ports import FencingTokenError
from agentos_server.audit_support import actor_of, audit, audit_best_effort, source_of

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/flows", tags=["v2-flows"])


class RunFlowRequest(BaseModel):
    inputs: Dict[str, Any] = Field(default_factory=dict)
    version: Optional[int] = None
    # 4.3: run the draft, or the version an environment points to now. Neither version nor environment: production
    # if set, else the latest published version (API compatibility).
    environment: Optional[Literal["draft", "staging", "production"]] = None


class PublishRequest(BaseModel):
    """4.3: a short change note is required for every publish (stored with the immutable version)."""
    note: str = Field(..., min_length=1, max_length=500)


class ApprovalRequestBody(BaseModel):
    node_id: str
    decision: Any = True  # bool or "reject"/"approve"
    # 4.1b: the second, explicit click for a card with look-alike / non-ASCII destinations
    confirm_lookalike: bool = False
    # 5.7a F02: the approval request the operator saw (the wait event's seq), as Slack/email already send. When
    # given, a decision for any other (stale/unknown) request is refused 409. Optional for v1/API compatibility.
    version: Optional[int] = None


# ---------------------------------------------------------------------------
# Flow CRUD & Publish & Versions
# ---------------------------------------------------------------------------

def _who(request: Request) -> Optional[Dict[str, Any]]:
    """3.4: the caller as recorded in run events and on published versions ({user_id, username})."""
    p = getattr(request.state, "principal", None)
    if p is None:
        return None
    return {"user_id": p.actor_id, "username": p.username or p.actor, "via": p.kind}


def _publish_digest(flow: FlowRecord) -> Optional[str]:
    """The content_sha256 that publishing this record would store (same computation as publish_flow)."""
    try:
        fd = FlowDefinition(id=flow.id, name=flow.name, entrypoint=flow.entrypoint, nodes=flow.nodes,
                            edges=flow.edges, loops=flow.loops)
    except Exception:
        return None
    return hashlib.sha256(json.dumps(fd.model_dump(mode="json"), sort_keys=True).encode("utf-8")).hexdigest()


async def _with_publish_view(storage: Any, flow: FlowRecord) -> FlowRecord:
    """3.4 Part 0c: add published_version / unpublished_changes so the UI shows "published vN" or "draft";
    4.3: and the version each environment points to (``deployed``)."""
    versions = await storage.flows.list_versions(flow.id)
    latest = versions[-1] if versions else None
    deployed = None
    if getattr(storage, "deployments", None) is not None and latest is not None:
        cur = await storage.deployments.current(flow.id)
        deployed = {env: (cur[env].version if env in cur else None) for env in ("staging", "production")}
    if latest is None:
        return flow.model_copy(update={"published_version": None, "unpublished_changes": True, "deployed": deployed})
    if flow.status == "published" and flow.version == latest.version:
        changed = False
    else:
        changed = _publish_digest(flow) != latest.content_sha256
    return flow.model_copy(update={"published_version": latest.version, "unpublished_changes": changed,
                                   "deployed": deployed})


@router.get("", response_model=List[FlowRecord])
async def list_flows(request: Request) -> List[FlowRecord]:
    storage = request.app.state.storage
    return [await _with_publish_view(storage, f) for f in await storage.flows.list_flows()]


@router.post("", response_model=FlowRecord, status_code=201)
async def create_flow(flow: FlowRecord, request: Request) -> FlowRecord:
    storage = request.app.state.storage
    existing = await storage.flows.get_draft(flow.id)
    if existing is not None:
        raise HTTPException(status_code=400, detail=f"Flow {flow.id!r} draft already exists; use PUT to update")
    await _save_draft_audited(request, flow, created=True)
    return (await storage.flows.get_draft(flow.id)) or flow


def _flow_digest(flow: FlowRecord) -> str:
    body = {"entrypoint": flow.entrypoint, "nodes": flow.nodes, "edges": flow.edges, "loops": flow.loops}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode("utf-8")).hexdigest()


async def _save_draft_audited(request: Request, flow: FlowRecord, created: bool) -> None:
    """3.1: validate (no side effect) -> audit flow.save (refused or ok; 503 if the entry cannot be written)
    -> apply. Details: counts and the content sha256 only (never node configs or prompts)."""
    storage = request.app.state.storage
    # response-only / server-set fields are never taken from the client
    flow = flow.model_copy(update={"published_version": None, "unpublished_changes": None, "published_by": None,
                                   "test_gate": None, "change_note": None, "deployments": None,
                                   "deployed": None})
    details = {"created": created, "nodes": len(flow.nodes or {}), "edges": len(flow.edges or []),
               "content_sha256": _flow_digest(flow)}
    try:
        _check_node_models(flow.nodes)
        FlowDefinition(id=flow.id, name=flow.name, entrypoint=flow.entrypoint, nodes=flow.nodes, edges=flow.edges,
                       loops=flow.loops)
    except HTTPException as err:
        await audit(request, "flow.save", "flow", flow.id, outcome="refused", details={**details, "reason": "model"})
        raise err
    except (InvalidFlowConfigError, ValueError) as err:
        await audit(request, "flow.save", "flow", flow.id, outcome="refused",
                    details={**details, "reason": "invalid_definition"})
        raise HTTPException(status_code=400, detail=str(err))
    await audit(request, "flow.save", "flow", flow.id, details=details)
    try:
        await storage.flows.put_draft(flow)
    except (InvalidFlowConfigError, ValueError) as err:
        await audit_best_effort(request.app, "flow.save", "flow", flow.id, outcome="failed", details=details,
                                actor=actor_of(request), source=source_of(request))
        raise HTTPException(status_code=400, detail=str(err))
    # 4.3: a flow first saved through 4.3 is a new flow (auto-deploy to production off); flows from before 4.3 were
    # given their settings by the startup migration
    from agentos.engine.flows.environments import ensure_new_flow_settings
    await ensure_new_flow_settings(storage, flow.id, _who(request))


@router.get("/{flow_id}", response_model=FlowRecord)
async def get_flow(flow_id: str, request: Request) -> FlowRecord:
    storage = request.app.state.storage
    draft = await storage.flows.get_draft(flow_id)
    if draft is not None:
        return await _with_publish_view(storage, draft)
    versions = await storage.flows.list_versions(flow_id)
    if versions:
        return await _with_publish_view(storage, versions[-1])
    raise HTTPException(status_code=404, detail=f"Flow {flow_id!r} not found")


@router.put("/{flow_id}", response_model=FlowRecord)
async def put_flow(flow_id: str, flow: FlowRecord, request: Request) -> FlowRecord:
    storage = request.app.state.storage
    if flow.id != flow_id:
        raise HTTPException(status_code=400, detail=f"Path flow_id {flow_id!r} does not match body id {flow.id!r}")
    await _save_draft_audited(request, flow, created=False)
    saved = await storage.flows.get_draft(flow_id)
    if saved is None:
        raise HTTPException(status_code=500, detail="Failed to save flow draft")
    return await _with_publish_view(storage, saved)


@router.delete("/{flow_id}")
async def delete_flow(flow_id: str, request: Request) -> Dict[str, bool]:
    """Requirement 7: Deletion guard — published versions cannot be deleted (returns 409)."""
    storage = request.app.state.storage
    versions = await storage.flows.list_versions(flow_id)
    if versions:
        await audit(request, "flow.delete", "flow", flow_id, outcome="refused",
                    details={"reason": "published_versions_exist", "versions": len(versions)})
        raise HTTPException(
            status_code=409,
            detail="Cannot delete flow with published versions; use archive instead",
        )
    if await storage.flows.get_draft(flow_id) is None:
        raise HTTPException(status_code=404, detail=f"Flow {flow_id!r} not found")
    await audit(request, "flow.delete", "flow", flow_id)
    try:
        deleted = await storage.flows.delete_flow(flow_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Flow {flow_id!r} not found")
        return {"deleted": True}
    except ValueError as err:
        raise HTTPException(status_code=409, detail=str(err))


@router.post("/{flow_id}/archive", response_model=FlowRecord)
async def archive_flow(flow_id: str, request: Request) -> FlowRecord:
    """Explicit archive endpoint."""
    storage = request.app.state.storage
    if not await storage.flows.list_versions(flow_id) and await storage.flows.get_draft(flow_id) is None:
        raise HTTPException(status_code=404, detail=f"Flow {flow_id!r} not found")
    await audit(request, "flow.archive", "flow", flow_id)
    try:
        return await storage.flows.archive_flow(flow_id)
    except ValueError as err:
        await audit_best_effort(request.app, "flow.archive", "flow", flow_id, outcome="failed",
                                actor=actor_of(request), source=source_of(request))
        raise HTTPException(status_code=404, detail=str(err))


@router.post("/{flow_id}/publish", response_model=FlowRecord, status_code=200)
async def publish_flow(flow_id: str, body: PublishRequest, request: Request) -> FlowRecord:
    """
    Requirement 2 & 4: Publish gate with StaticFlowAnalyzer + atomic version allocation.
    Stores content_sha256 and policy_hash with the immutable published version.
    """
    storage = request.app.state.storage
    draft = await storage.flows.get_draft(flow_id)
    if draft is None:
        raise HTTPException(status_code=404, detail=f"Flow {flow_id!r} draft not found")

    try:
        flow_def = FlowDefinition(
            id=draft.id,
            name=draft.name,
            entrypoint=draft.entrypoint,
            nodes=draft.nodes,
            edges=draft.edges,
            loops=draft.loops,
        )
    except Exception as err:
        from agentos.governance.telemetry import record_refused_publish
        record_refused_publish()
        await audit(request, "flow.publish", "flow", flow_id, outcome="refused",
                    details={"reason": "structural_validation_failed"})
        raise HTTPException(status_code=400, detail=f"Flow structural validation failed: {err}")

    # 2.3: per-node model choice limited to enabled providers
    try:
        _check_node_models(draft.nodes)
    except HTTPException:
        from agentos.governance.telemetry import record_refused_publish
        record_refused_publish()
        await audit(request, "flow.publish", "flow", flow_id, outcome="refused", details={"reason": "model"})
        raise

    note = body.note.strip()
    if not note:
        raise HTTPException(status_code=422, detail="a change note is required (1-500 characters)")

    # 2.3: resolve subflow summaries (exact published versions), with cycle and depth checks
    summaries = await _resolve_subflow_summaries(storage, flow_def)

    # Run publish gate verification
    policy = getattr(request.app.state, "security_policy", None) or SecurityPolicy()
    from agentos.storage.company_rules_store import refresh_policy

    await refresh_policy(storage, policy)  # 6.1: the active company rules of THIS storage (any server process)
    # 2.5a: same tool lookup as the runtime proxy (built-ins + approved MCP tools); unreviewed or changed
    # MCP tools refuse publish, and the summary records the hashes of the MCP tools this version uses.
    from agentos.engine.flows.tool_catalog import catalog_for_storage

    # 4.5: + the knowledge base index (knowledge_search: the KB must exist and allow this flow)
    catalog = await catalog_for_storage(storage)
    analyzer = StaticFlowAnalyzer(flow=flow_def, policy=policy, subflow_summaries=summaries, tool_catalog=catalog)
    res = analyzer.verify()
    if not res.is_valid:
        from agentos.governance.telemetry import record_refused_publish
        record_refused_publish()
        # 3.1: the refusal is audited with the violated rule names (node.argument), not the payload
        rules = sorted({f"{v.node_id}.{v.target_arg}" for v in res.violations})
        await audit(request, "flow.publish", "flow", flow_id, outcome="refused",
                    details={"violated_rules": rules[:50], "violations": len(res.violations)})
        notify = getattr(request.app.state, "notify", None)  # 3.3: "attack blocked" alert (metadata only)
        if notify is not None:
            await notify.on_publish_refused(flow_id, len(res.violations))
        violations_payload = [
            {
                "node_id": v.node_id,
                "target_arg": v.target_arg,
                "path": v.path,
                "reason": v.reason,
            }
            for v in res.violations
        ]
        raise HTTPException(
            status_code=400,
            detail={
                "error": "Publish refused: security violations found",
                "violations": violations_payload,
                "company_notes": res.company_notes,  # 6.1: which company rules apply to which node
            },
        )

    # 5.1 (D11): every OAuth connection the flow names must be usable by the PUBLISHER (owner, admin-shared, admin)
    oauth = getattr(request.app.state, "oauth", None)
    if oauth is not None:
        from agentos.integrations.oauth.flowrefs import publish_problems

        p = getattr(request.state, "principal", None)
        username = (p.username if p.kind != "legacy" else p.actor) if p is not None else None
        problems = await publish_problems(oauth.store, draft.nodes, username, getattr(p, "role", None))
        if problems:
            from agentos.governance.telemetry import record_refused_publish
            record_refused_publish()
            await audit(request, "flow.publish", "flow", flow_id, outcome="refused", details={
                "reason": "oauth_connection", "nodes": sorted({x["node_id"] for x in problems})[:50]})
            raise HTTPException(status_code=403, detail={"error": "Publish refused: OAuth connection",
                                                         "connections": problems})

    # 4.2: "require tests to pass" (per flow, default off). Runs after the static check, against the draft, with the
    # flow's gate model (default MOCK) and fake transports only. block: any failing case (or no case) refuses.
    gate = await _test_gate(request, flow_id, draft)
    if gate is not None and not gate["passed"] and gate["mode"] == "block":
        from agentos.governance.telemetry import record_refused_publish
        record_refused_publish()
        await audit(request, "flow.publish", "flow", flow_id, outcome="refused", details={
            "reason": "tests_failed", "suite_run_id": gate["suite_run_id"], **gate["counts"]})
        raise HTTPException(status_code=400, detail={"error": "Publish refused: tests failed", "test_gate": gate})

    # Compute content_sha256 and policy_hash
    content_bytes = json.dumps(flow_def.model_dump(mode="json"), sort_keys=True).encode("utf-8")
    content_sha256 = hashlib.sha256(content_bytes).hexdigest()
    from agentos.engine.flows.environments import policy_hash as _policy_hash

    policy_hash = _policy_hash(policy)  # 6.1: one definition (unchanged when no company rules are active)

    # 3.1: audit before applying (fail closed: 503 and no new version if the entry cannot be written)
    await audit(request, "flow.publish", "flow", flow_id, details={
        "content_sha256": content_sha256, "policy_hash": policy_hash,
        "expected_version": len(await storage.flows.list_versions(flow_id)) + 1,
        "note_chars": len(note),
    })
    # Atomically assign version and persist published flow
    analysis_summary = analyzer.summary()
    tool_warnings = _check_agent_tool_support(draft.nodes)
    if tool_warnings:
        analysis_summary["tool_warnings"] = tool_warnings
        analysis_summary["warnings"] = (analysis_summary.get("warnings") or []) + tool_warnings
    published = await storage.flows.publish(
        flow_id=flow_id,
        content_sha256=content_sha256,
        policy_hash=policy_hash,
        analysis=analysis_summary,
        published_by=(_who(request) or {}).get("user_id"),
        change_note=note,
    )
    # 4.3: publishing creates the version only; then auto-deploy per the flow's settings (staging default on,
    # production on only for flows from before 4.3). Never a publish failure; each deployment is audited.
    deployments = await _auto_deploy(request, flow_id, published.version, note)
    view = await _with_publish_view(storage, published)
    update: Dict[str, Any] = {"deployments": deployments}
    if gate is not None:
        update["test_gate"] = gate
    return view.model_copy(update=update)


async def _auto_deploy(request: Request, flow_id: str, version: Optional[int], note: str) -> Optional[Dict[str, Any]]:
    from agentos_server.routes_v2.environments import deployment_service

    storage = request.app.state.storage
    if getattr(storage, "deployments", None) is None or version is None:
        return None
    out = await deployment_service(request).after_publish(flow_id, version, actor=_who(request), note=note)
    for env, res in out.items():
        if not res.get("deployed") and res.get("reason") == "auto-deploy is off":
            continue  # nothing was attempted
        await audit_best_effort(request.app, "flow.promote", "flow", flow_id,
                                outcome="ok" if res.get("deployed") else "refused",
                                details={"environment": env, "action": "publish", "to": version,
                                         "reason": res.get("reason")},
                                actor=actor_of(request), source=source_of(request))
    return out


async def _test_gate(request: Request, flow_id: str, draft: FlowRecord) -> Optional[Dict[str, Any]]:
    from agentos.builder.flowtests import flowtests_store_for, gate_check
    from agentos.builder.flowtests.runner import flow_dict
    from agentos_server.routes_v2.flow_tests import test_env

    store = flowtests_store_for(request.app.state.storage)
    p = getattr(request.state, "principal", None)
    return await gate_check(store, await test_env(request), flow_id, flow_dict(draft),
                            started_by=(p.username or p.actor) if p is not None else None)


def _check_node_models(nodes: Dict[str, Any]) -> None:
    """Reject a per-node `model` (llm/agent) that is not served by an enabled provider."""
    from agentos.integrations.llm.provider_registry import enabled_model_ids
    from agentos.integrations.llm.router_factory import get_fallback_policy_cache

    allowed: Optional[set] = None
    for nid, node in (nodes or {}).items():
        node_dict = node if isinstance(node, dict) else node.model_dump()
        model = (node_dict.get("config") or {}).get("model")
        if node_dict.get("type") not in ("llm", "agent") or not model:
            continue
        if allowed is None:
            allowed = enabled_model_ids(get_fallback_policy_cache())
        if model not in allowed:
            raise HTTPException(
                status_code=400,
                detail=f"Node {nid!r}: model {model!r} is not provided by an enabled provider",
            )


def _check_agent_tool_support(nodes: Dict[str, Any]) -> list[str]:
    """4.4: Return warnings for any agent node that uses tools with a model lacking tool support."""
    from agentos.integrations.llm.provider_registry import model_supports_tools

    warnings: list[str] = []
    for nid, node in (nodes or {}).items():
        node_dict = node if isinstance(node, dict) else node.model_dump()
        if node_dict.get("type") == "agent":
            cfg = node_dict.get("config") or {}
            tools = cfg.get("tools") or []
            model = cfg.get("model")
            if tools and model and not model_supports_tools(model):
                warnings.append(
                    f"Agent node {nid!r} uses tools with model {model!r}, which does not report tool-calling support."
                )
    return warnings


async def _resolve_subflow_summaries(storage: Any, flow_def: FlowDefinition) -> Dict[Any, Any]:
    """Subflow summaries (2.3); the logic is shared with the 4.3 promote re-check (agentos.engine.flows.environments)."""
    from agentos.engine.flows.environments import SubflowError, resolve_subflow_summaries

    try:
        return await resolve_subflow_summaries(storage, flow_def)
    except SubflowError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/{flow_id}/versions", response_model=List[FlowRecord])
async def list_flow_versions(flow_id: str, request: Request) -> List[FlowRecord]:
    storage = request.app.state.storage
    return await storage.flows.list_versions(flow_id)


@router.get("/{flow_id}/versions/{version}", response_model=FlowRecord)
async def get_flow_version(flow_id: str, version: int, request: Request) -> FlowRecord:
    storage = request.app.state.storage
    rec = await storage.flows.get_version(flow_id, version)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Flow {flow_id!r} version {version} not found")
    return rec


# ---------------------------------------------------------------------------
# Flow Runs, Events Stream/Poll & Approval
# ---------------------------------------------------------------------------

@router.post("/{flow_id}/runs", status_code=201)
async def enqueue_run(flow_id: str, body: RunFlowRequest, request: Request) -> Dict[str, Any]:
    """
    Requirement 5: Manual trigger inputs are labeled untrusted by default.
    Enqueues run to the QueueBackend.
    """
    storage = request.app.state.storage
    queue = request.app.state.queue

    # 4.3: what runs: the draft, an environment's version (resolved NOW, at run start), a specific version, or
    # (neither given) production if set, else the latest published version
    from agentos.engine.flows.environments import EnvError, resolve_run_target, static_check

    try:
        target_version, environment = await resolve_run_target(storage, flow_id, body.environment, body.version)
    except EnvError as err:
        raise HTTPException(status_code=err.status, detail=str(err))
    snapshot = None
    if environment == "draft":
        draft = await storage.flows.get_draft(flow_id)
        if draft is None:
            raise HTTPException(status_code=404, detail=f"Flow {flow_id!r} draft not found")
        policy = getattr(request.app.state, "security_policy", None) or SecurityPolicy()
        from agentos.storage.company_rules_store import refresh_policy

        await refresh_policy(storage, policy)  # 6.1
        check = await static_check(storage, policy, draft)
        if not check["passed"]:
            raise HTTPException(status_code=400, detail={
                "error": "Draft run refused: security violations found", "violations": check["violations"]})
        from agentos.builder.flowtests.runner import flow_dict
        from agentos.builder.flowtests.runner import snapshot as make_snapshot
        snapshot = make_snapshot(flow_dict(draft), "draft", None)

    run_id = f"run_{uuid.uuid4().hex[:12]}"
    # 3.1: inputs are run data (untrusted payload): never audited, only ids and the version
    await audit(request, "run.start", "run", run_id,
                details={"flow_id": flow_id, "version": target_version, "environment": environment,
                         "trigger": "manual"})
    run_record = RunRecord(
        run_id=run_id,
        mission_name=flow_id,
        flow_id=flow_id,
        flow_version=target_version,
        status="queued",
        trigger="manual",
        started_by=_who(request),
        environment=environment,
        flow_snapshot=snapshot,
    )
    await storage.runs.put(run_record)
    await queue.enqueue(
        run_id=run_id,
        flow_id=flow_id,
        version=target_version or 0,  # 0: a draft run (the worker runs the run's snapshot)
        inputs=body.inputs,
    )
    return {
        "run_id": run_id,
        "flow_id": flow_id,
        "version": target_version,
        "environment": environment,
        "status": "queued",
    }


@router.get("/{flow_id}/runs", response_model=List[RunRecord])
async def list_flow_runs(flow_id: str, request: Request) -> List[RunRecord]:
    storage = request.app.state.storage
    all_runs = await storage.runs.list(limit=500)
    return [r for r in all_runs if r.flow_id == flow_id or r.mission_name == flow_id]


@router.get("/{flow_id}/runs/{run_id}", response_model=RunRecord)
async def get_flow_run(flow_id: str, run_id: str, request: Request) -> RunRecord:
    storage = request.app.state.storage
    rec = await storage.runs.get(run_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Run {run_id!r} not found")
    return rec


@router.get("/{flow_id}/runs/{run_id}/events", response_model=List[EventRecord])
async def poll_flow_run_events(
    flow_id: str,
    run_id: str,
    request: Request,
    after_seq: int = Query(0, ge=0),
) -> List[EventRecord]:
    """Poll run events with seq > after_seq."""
    storage = request.app.state.storage
    rec = await storage.runs.get(run_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Run {run_id!r} not found")
    return await storage.events.list(run_id, after_seq=after_seq)


@router.websocket("/{flow_id}/runs/{run_id}/events")
async def stream_flow_run_events(
    websocket: WebSocket,
    flow_id: str,
    run_id: str,
    after_seq: int = Query(0, ge=0),
) -> None:
    """
    WebSocket endpoint streaming events as they appear.
    Requires WebSocket subprotocol 'agentos.token.<token>' (validated by ASGI middleware).
    ``after_seq`` (default 0) replays only events with seq > after_seq, so a reconnecting
    client resumes without gaps or duplicates.
    """
    app = websocket.app
    storage = app.state.storage
    rec = await storage.runs.get(run_id)
    if rec is None:
        await websocket.close(code=4004, reason=f"Run {run_id} not found")
        return

    await websocket.accept(subprotocol="agentos.v1")
    logger.info("WebSocket connected for flow run %s", run_id)

    last_seq = after_seq
    try:
        while True:
            events = await storage.events.list(run_id, after_seq=last_seq)
            for ev in events:
                await websocket.send_text(ev.model_dump_json())
                last_seq = ev.seq

            # Check run status
            run_rec = await storage.runs.get(run_id)
            if run_rec and run_rec.status in ("completed", "succeeded", "failed", "cancelled"):
                # Drain events appended between the read above and the status check, so the
                # client never misses the final events before run_finished.
                for ev in await storage.events.list(run_id, after_seq=last_seq):
                    await websocket.send_text(ev.model_dump_json())
                    last_seq = ev.seq
                await websocket.send_text(json.dumps({
                    "event": "run_finished",
                    "status": run_rec.status,
                    "error": run_rec.error,
                    "outputs": run_rec.outputs,
                }))
                break

            await asyncio.sleep(0.1)
    except WebSocketDisconnect:
        logger.info("WebSocket disconnected for run %s", run_id)
    except Exception as e:
        logger.error("Error streaming run %s: %s", run_id, e)


PARK_WAIT_S = 3.0  # 3.1: bounded park wait inside the request (tests shorten it); passed to the decide path


@router.post("/{flow_id}/runs/{run_id}/approve")
async def approve_flow_run(
    flow_id: str,
    run_id: str,
    body: ApprovalRequestBody,
    request: Request,
) -> Dict[str, Any]:
    """
    Requirement 6: Deliver operator approval decision.
    - Only for runs in waiting at the named approval node.
    - Idempotent (second call is a no-op returning same result).
    - Decision can be 'reject' or False (fails run cleanly without executing sink).
    5.2: the body lives in agentos_server/approvals/decide.py, the ONE decide path shared with Slack and email.
    """
    from agentos_server.approvals.decide import Actor, decide

    p = getattr(request.state, "principal", None)
    actor = Actor(user_id=getattr(p, "user_id", None), username=(p.username or p.actor) if p else "anonymous",
                  role=getattr(p, "role", "") or "", via=getattr(p, "kind", "") or "")
    return await decide(request, actor=actor, flow_id=flow_id, run_id=run_id, node_id=body.node_id,
                        decision=body.decision, confirm_lookalike=body.confirm_lookalike, channel="ui",
                        version=body.version, park_wait_s=PARK_WAIT_S)


class ApprovalValuesBody(BaseModel):
    node_id: str = Field(min_length=1, max_length=200)


@router.post("/{flow_id}/runs/{run_id}/approval-values")
async def approval_values(flow_id: str, run_id: str, body: ApprovalValuesBody, request: Request) -> Dict[str, Any]:
    """6.2 (owner decision, T-14): the exact argument values of the call waiting for approval at ``node_id``, with
    PII storage tokens resolved for the approver. Only while the wait is open; each resolved token is audited as
    ``pii.reveal`` (reason ``approval``). Needs the ``approve`` capability."""
    from agentos_server.approvals.decide import current_wait
    from agentos_server.routes_v2.pii import resolve_for_approval

    storage = request.app.state.storage
    run_rec = await storage.runs.get(run_id)
    if run_rec is None or (getattr(run_rec, "flow_id", None) and run_rec.flow_id != flow_id):
        raise HTTPException(status_code=404, detail=f"Run {run_id!r} not found")
    wait, dec = current_wait(await storage.events.list(run_id, after_seq=0), body.node_id)
    if wait is None or dec is not None:
        return {"waiting": False}
    data = wait.data or {}
    sink = {n: s.get("value") for n, s in (data.get("sink_args") or {}).items() if isinstance(s, dict) and "value" in s}
    values = await resolve_for_approval(request, {"arguments": data.get("arguments") or {}, "sink_args": sink,
                                                  "sinks": data.get("sinks") or []},
                                        run_id=run_id, node_id=body.node_id)
    return {"waiting": True, "version": wait.seq, **values}


@router.get("/{flow_id}/runs/{run_id}/approval-votes")
async def approval_votes(flow_id: str, run_id: str, node_id: str, request: Request) -> Dict[str, Any]:
    """6.1 Part B: the open wait's two-person approval progress ("1 of 2 approvals", who approved). Read-only."""
    from agentos.integrations.approvals.store import approval_store_for
    from agentos_server.approvals.decide import current_wait, votes_for

    storage = request.app.state.storage
    run_rec = await storage.runs.get(run_id)
    if run_rec is None or (getattr(run_rec, "flow_id", None) and run_rec.flow_id != flow_id):
        raise HTTPException(status_code=404, detail=f"Run {run_id!r} not found")
    wait, dec = current_wait(await storage.events.list(run_id, after_seq=0), node_id)
    if wait is None or dec is not None:
        return {"waiting": False, "votes": 0, "required_approvers": 1, "approved_by": []}
    data = wait.data or {}
    needed = int(data.get("required_approvers") or 1)
    return {"waiting": True, "version": wait.seq, "args_hash": data.get("args_hash"),
            "different_groups": bool(data.get("different_groups")),
            **await votes_for(approval_store_for(storage), run_id, node_id, wait.seq, needed)}
