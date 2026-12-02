"""5.2 D1: the ONE server-side decide function. The UI route (POST /api/v2/flows/{flow_id}/runs/{run_id}/approve),
Slack interactions (HTTP + Socket Mode) and the email approval page all call ``decide``; there is no second
implementation. A remote caller contributes only: who (an AgentOS user resolved by the caller from a session or a
verified Slack identity), which approval (run, node, version) and approve / reject.

Order of checks (docs/evidence/5.2.md D1): run + flow, test run, role, per-flow approver rule, version, expiry,
separation of duties, claim (exactly one decision across workers), audit BEFORE apply, engine.approve (fencing /
park wait as in 3.1), look-alike confirmation (engine).
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any, Literal, Optional

from fastapi import HTTPException, Request

from agentos.access.permissions import allows
from agentos.approvals.models import Claim, claim_id
from agentos.approvals.store import approval_store_for
from agentos.flows.engine import FlowEngine
from agentos.flows.policy import SecurityPolicy
from agentos.flows.state import RunStatus
from agentos.storage.ports import FencingTokenError
from agentos_server.audit_support import audit

logger = logging.getLogger(__name__)

Channel = Literal["ui", "slack", "email"]
STALE_CLAIM_S = 120.0
PARK_WAIT_S = 3.0
PARK_POLL_S = 0.05


@dataclass(frozen=True)
class Actor:
    """The deciding AgentOS user. ``user_id`` None only for the legacy local token (admin)."""
    user_id: Optional[str]
    username: str
    role: str
    via: str  # session | pat | legacy | slack | email

    def who(self) -> dict[str, Any]:
        """Recorded as ``decided_by`` on the approval_decision event (3.4 format)."""
        from agentos.access.service import LEGACY_PRINCIPAL

        return {"user_id": self.user_id or LEGACY_PRINCIPAL, "username": self.username, "via": self.via}


class DecisionRefused(HTTPException):
    """HTTPException with a machine reason (Slack / email map it to an ephemeral message)."""

    def __init__(self, status_code: int, reason: str, message: str, extra: Optional[dict[str, Any]] = None) -> None:
        super().__init__(status_code=status_code, detail=message if extra is None else {"detail": message, **extra})
        self.reason = reason
        self.message = message


def _now(request: Request) -> float:
    clock = getattr(request.app.state, "approvals_clock", None)
    return clock() if clock is not None else time.time()


def _ts(ev: Any) -> float:
    return ev.ts.timestamp() if hasattr(ev.ts, "timestamp") else float(ev.ts)


def current_wait(events: list[Any], node_id: str) -> tuple[Optional[Any], Optional[Any]]:
    """(latest node_waiting on node_id, approval_decision after it or None)."""
    wait = next((e for e in reversed(events) if e.type == "node_waiting" and (e.data or {}).get("node_id") == node_id
                 and (e.data or {}).get("reason") != "timer"), None)
    if wait is None:
        return None, None
    dec = next((e for e in events if e.seq > wait.seq and e.type == "approval_decision"
                and (e.data or {}).get("node_id") == node_id), None)
    return wait, dec


def decided_by_name(dec: Any) -> str:
    by = (dec.data or {}).get("decided_by") or {}
    return str(by.get("username") or by.get("user_id") or "another approver")


async def expires_at(request: Request, flow_id: str, wait: Any) -> float:
    s = await approval_store_for(request.app.state.storage).get_settings(flow_id)
    return _ts(wait) + s.expiry_minutes * 60


async def _wait_until_parked(queue: Any, run_id: str, wait_s: float = PARK_WAIT_S) -> bool:
    """True once the run's queue job no longer holds a worker lease (bounded wait inside the request, 3.1)."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait_s
    while True:
        job = await queue.get_job_by_run_id(run_id) if queue is not None else None
        if job is None or job.status != "leased":
            return True
        if loop.time() >= deadline:
            return False
        await asyncio.sleep(PARK_POLL_S)


async def _refuse(request: Request, actor: Actor, channel: Channel, run_id: str, flow_id: str, node_id: str,
                  status: int, reason: str, message: str, extra: Optional[dict[str, Any]] = None) -> None:
    kw: dict[str, Any] = {} if channel == "ui" else {"actor": actor.username, "source": channel}
    await audit(request, "approval.decide", "run", run_id, outcome="refused",
                details={"flow_id": flow_id, "node_id": node_id, "reason": reason, "channel": channel}, **kw)
    raise DecisionRefused(status, reason, message, extra)


async def decide(request: Request, *, actor: Actor, flow_id: str, run_id: str, node_id: str, decision: Any,
                 confirm_lookalike: bool = False, channel: Channel = "ui",
                 version: Optional[int] = None, park_wait_s: float = PARK_WAIT_S) -> dict[str, Any]:
    """Apply one decision or raise HTTPException / DecisionRefused. Returns {run_id, status, error}."""
    app_state = request.app.state
    storage = app_state.storage
    store = approval_store_for(storage)
    remote = channel != "ui"

    run_rec = await storage.runs.get(run_id)
    if run_rec is None or (getattr(run_rec, "flow_id", None) and run_rec.flow_id != flow_id):
        raise DecisionRefused(404, "not_found", f"Run {run_id!r} not found")
    from agentos.flowtests.guard import TEST_RUN_MESSAGE, is_test_run

    if is_test_run(run_rec):  # 4.2: never resumed with the app transports (real channels)
        await _refuse(request, actor, channel, run_id, flow_id, node_id, 409, "test_run", TEST_RUN_MESSAGE)
    if not allows(actor.role, "approve"):  # the middleware checks this for UI calls; remote callers re-check here
        await _refuse(request, actor, channel, run_id, flow_id, node_id, 403, "role",
                      f"Your AgentOS role ({actor.role}) cannot approve or reject runs")
    settings = await store.get_settings(flow_id)
    if not settings.approvers.allows(actor.user_id, actor.role):
        await _refuse(request, actor, channel, run_id, flow_id, node_id, 403, "not_allowed_for_flow",
                      "You are not an allowed approver for this flow")

    version_no = run_rec.flow_version
    if version_no is None and run_rec.environment != "draft":
        versions = await storage.flows.list_versions(flow_id)
        if not versions:
            raise HTTPException(status_code=400, detail="Run has no associated flow version")
        version_no = versions[-1].version

    # 4.3: the run's own version (a draft run: its snapshot) and its environment's transports
    from agentos.flows.environments import run_flow_and_registry

    flow_def, approve_registry = await run_flow_and_registry(
        storage, run_rec, flow_id, version_no, getattr(app_state, "transport_registry", None) or {},
        getattr(app_state, "staging_registry", None))
    if flow_def is None:
        raise HTTPException(status_code=404, detail=f"Flow {flow_id!r} v{version_no} not found")
    flow_rec = await storage.flows.get_version(flow_id, version_no) if version_no else None

    engine = FlowEngine(
        flow=flow_def, storage=storage,
        policy=getattr(app_state, "security_policy", None) or SecurityPolicy(),
        transport_registry=approve_registry or None,
        usage=getattr(app_state, "usage", None),  # 3.2
        sandbox=getattr(app_state, "sandbox", None),  # 3.5
    )

    queue = app_state.queue
    # 3.1 (approval race): wait briefly for the worker to release the lease, else 409 "retry". One decision per
    # run at a time in this process; the claim below makes it one decision across workers (5.2 D5).
    locks: Optional[dict[str, asyncio.Lock]] = getattr(app_state, "approval_locks", None)
    if locks is None:
        locks = {}
        app_state.approval_locks = locks
    lock = locks.setdefault(run_id, asyncio.Lock())
    approve = decision is True or str(decision).lower() in ("true", "approve", "approved")
    held: Optional[str] = None
    async with lock:
        if not await _wait_until_parked(queue, run_id, park_wait_s):
            raise HTTPException(status_code=409, detail={
                "detail": f"Run {run_id} is still being parked by the worker; retry the decision in a moment",
                "retry": True,
            })
        events = await storage.events.list(run_id, after_seq=0)
        wait, dec = current_wait(events, node_id)
        prior = [e for e in events if e.type == "approval_decision" and (e.data or {}).get("node_id") == node_id]
        if wait is not None and dec is None:
            if version is not None and version != wait.seq:
                await _refuse(request, actor, channel, run_id, flow_id, node_id, 409, "stale_version",
                              "This approval request is out of date (the run asked again); use the latest one")
            if _now(request) > _ts(wait) + settings.expiry_minutes * 60:
                await _refuse(request, actor, channel, run_id, flow_id, node_id, 409, "expired",
                              "This approval expired; an admin can cancel the run")
        elif remote:
            if dec is not None or prior:
                by = decided_by_name(dec or prior[-1])
                await _refuse(request, actor, channel, run_id, flow_id, node_id, 409, "already_decided",
                              f"Already decided by {by}")
            await _refuse(request, actor, channel, run_id, flow_id, node_id, 409, "not_waiting",
                          "This run is not waiting for this approval")

        # 3.4 separation of duties (admin config, default off)
        if getattr(app_state, "separation_of_duties", False) and not prior:
            who = actor.who()
            if flow_rec and flow_rec.published_by and flow_rec.published_by == who["user_id"]:
                kw: dict[str, Any] = {} if channel == "ui" else {"actor": actor.username, "source": channel}
                await audit(request, "approval.decide", "run", run_id, outcome="refused", details={
                    "flow_id": flow_id, "node_id": node_id, "reason": "separation_of_duties", "channel": channel},
                    **kw)
                raise DecisionRefused(403, "separation_of_duties",
                                      "Separation of duties: you published this flow version, so someone else must "
                                      "decide its approvals")

        # 5.2 D5: claim the open wait (first writer wins across workers)
        if wait is not None and dec is None:
            cid = claim_id(run_id, node_id, wait.seq)
            claim = Claim(id=cid, run_id=run_id, node_id=node_id, version=wait.seq, decision=approve,
                          user_id=actor.user_id, username=actor.username, channel=channel, ts=_now(request))
            won = await store.claim(claim)
            if not won:
                other = await store.get_claim(cid)
                if other is not None and _now(request) - other.ts > STALE_CLAIM_S:
                    await store.release_claim(cid)  # holder died before writing a decision
                    won = await store.claim(claim)
                if not won:
                    by = other.username if other is not None else "another approver"
                    await _refuse(request, actor, channel, run_id, flow_id, node_id, 409, "already_decided",
                                  f"Already being decided by {by}; refresh in a moment")
            held = cid

        # 3.1: audited before it is applied (503 and no decision if the entry cannot be written)
        kw2: dict[str, Any] = {} if channel == "ui" else {"actor": actor.username, "source": channel}
        try:
            await audit(request, "approval.decide", "run", run_id, details={
                "flow_id": flow_id, "node_id": node_id, "decision": "approve" if approve else "reject",
                "already_decided": bool(prior), "confirm_lookalike": confirm_lookalike, "channel": channel,
                "version": wait.seq if wait is not None else None,
            }, **kw2)
            state = await engine.approve(run_id=run_id, node_id=node_id, decision=decision, actor=actor.who(),
                                         confirm_lookalike=confirm_lookalike)
        except ValueError as err:
            await _release(store, held)
            raise DecisionRefused(400, "invalid", str(err))
        except FencingTokenError:
            await _release(store, held)
            raise HTTPException(status_code=409, detail={
                "detail": f"Run {run_id} is still being parked by the worker; retry the decision in a moment",
                "retry": True,
            })
        except BaseException:
            await _release(store, held)
            raise

    job = await queue.get_job_by_run_id(run_id)
    if job and hasattr(queue, "_lock") and hasattr(queue, "_jobs"):
        async with queue._lock:
            qjob = queue._jobs.get(job.job_id)
            if qjob:
                if state.status == RunStatus.SUCCEEDED:
                    qjob.status = "completed"
                    qjob.lease_id = None
                    qjob.leased_until = None
                elif state.status in (RunStatus.FAILED, RunStatus.CANCELLED):
                    qjob.status = "failed"
                    qjob.last_error = state.error or "rejected_by_operator"
                    qjob.lease_id = None
                    qjob.leased_until = None

    if held is not None:
        dispatch = getattr(app_state, "approval_dispatch", None)
        if dispatch is not None:  # best effort: update the Slack message (no buttons) / mark email refs closed
            try:
                await dispatch.on_decided(run_id, node_id, wait.seq, approve=approve, by=actor.username,
                                          channel=channel, ts=_now(request))
            except Exception as e:  # never undo a decision because a notification failed
                logger.warning("approval message update failed: %s", type(e).__name__)
    return {"run_id": run_id, "status": state.status.value, "error": state.error}


async def _release(store: Any, cid: Optional[str]) -> None:
    if cid is not None:
        try:
            await store.release_claim(cid)
        except Exception:  # pragma: no cover - a stale claim expires after STALE_CLAIM_S
            logger.warning("could not release an approval claim")
