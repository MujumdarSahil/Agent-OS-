"""Data retention policies and scheduled purge job (Milestone 6.3).

Supports global and per-flow retention policies for:
- runs (RunRecord + events + checkpoints + review items)
- run_data (payloads inside runs, events, checkpoints, review items; default 90 days)
- inbox_messages (message payloads on inbox-triggered runs; default 90 days)
- kb_documents (uploaded KB documents + chunks)

Audit log entries are NEVER deleted; every retention sweep records metadata-only
deletion counts in the audit chain.
"""

from __future__ import annotations

import datetime as _dt
import logging
import time
from typing import Any, Callable, Dict, List, Optional

from agentos.governance.compliance.models import (
    FlowRetentionOverride,
    RetentionPolicy,
    RetentionSettings,
    RetentionSweepResult,
)
from agentos.governance.compliance.store import ComplianceStore, compliance_store_for
from agentos.integrations.knowledge.store import knowledge_store_for
from agentos.governance.review.store import review_store_for
from agentos.integrations.approvals.store import approval_store_for

logger = logging.getLogger(__name__)

_EVENT_PAYLOAD_KEYS = (
    "inputs",
    "outputs",
    "arguments",
    "sink_args",
    "sinks",
    "prompt",
    "result",
    "response",
    "output",
    "body",
    "text",
    "attachments",
    "messages",
)
_INBOX_EVENT_KEYS = ("inputs", "body", "subject", "from", "to", "attachments", "payload")


def _ts_epoch(val: Any) -> Optional[float]:
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, _dt.datetime):
        dt = val if val.tzinfo else val.replace(tzinfo=_dt.timezone.utc)
        return dt.timestamp()
    if isinstance(val, str):
        try:
            dt = _dt.datetime.fromisoformat(val.replace("Z", "+00:00"))
            dt = dt if dt.tzinfo else dt.replace(tzinfo=_dt.timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _iso(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).isoformat(timespec="seconds")


def _purge_event_data(data: Dict[str, Any], keys: tuple[str, ...], marker: str) -> tuple[Dict[str, Any], bool]:
    changed = False
    out = dict(data or {})
    for k in keys:
        if k in out and out[k] not in (None, marker, {"_retention_purged": True}):
            out[k] = marker
            changed = True
    if changed:
        out["_retention_purged"] = True
    return out, changed


class RetentionService:
    """Manages retention settings and executes scheduled/manual retention sweeps."""

    def __init__(
        self,
        storage: Any,
        store: Optional[ComplianceStore] = None,
        audit_log: Any = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.storage = storage
        self.store = store or compliance_store_for(storage)
        self.audit = audit_log
        self.clock = clock

    async def get_settings(self) -> RetentionSettings:
        return await self.store.get_retention()

    async def update_settings(self, settings: RetentionSettings) -> RetentionSettings:
        updated = settings.model_copy(update={"updated_at": self.clock()})
        await self.store.put_retention(updated)
        return updated

    @staticmethod
    def effective_policy(settings: RetentionSettings, flow_id: Optional[str]) -> RetentionPolicy:
        base = settings.global_policy
        if not flow_id or flow_id not in settings.per_flow:
            return base
        ov: FlowRetentionOverride = settings.per_flow[flow_id]
        return RetentionPolicy(
            runs_days=ov.runs_days if ov.runs_days is not None else base.runs_days,
            run_data_days=ov.run_data_days if ov.run_data_days is not None else base.run_data_days,
            kb_documents_days=ov.kb_documents_days if ov.kb_documents_days is not None else base.kb_documents_days,
            inbox_messages_days=ov.inbox_messages_days if ov.inbox_messages_days is not None else base.inbox_messages_days,
            backups_days=base.backups_days,
        )

    async def run_sweep(
        self,
        *,
        now: Optional[float] = None,
        actor: str = "system",
        source: str = "scheduler",
        force_audit: bool = False,
    ) -> RetentionSweepResult:
        now_ts = now if now is not None else self.clock()
        settings = await self.get_settings()

        delete_runs: List[str] = []
        purge_run_data: List[Any] = []
        purge_inbox: List[Any] = []
        delete_kb_docs: List[tuple[str, str]] = []

        # ------------------------------------------------------------------ 1. Evaluate runs / run data / inbox
        runs = await self.storage.runs.list(limit=100_000)
        for r in runs:
            if r.status == "running":
                continue
            created_ts = _ts_epoch(r.created_at)
            if created_ts is None:
                continue
            age_s = now_ts - created_ts
            pol = self.effective_policy(settings, r.flow_id)

            if pol.runs_days is not None and age_s > pol.runs_days * 86400.0:
                delete_runs.append(r.run_id)
                continue

            if pol.run_data_days is not None and age_s > pol.run_data_days * 86400.0:
                already_purged = bool((r.outputs or {}).get("_retention_purged")) and r.flow_snapshot is None and r.error is None
                if not already_purged:
                    purge_run_data.append(r)
                    continue
                # Also check if any event payloads remain unpurged
                evs = await self.storage.events.list(r.run_id, after_seq=0)
                if any(any(k in (e.data or {}) and (e.data or {})[k] != "[expired by retention]" for k in _EVENT_PAYLOAD_KEYS) for e in evs):
                    purge_run_data.append(r)
                    continue

            if r.trigger == "inbox" and pol.inbox_messages_days is not None and age_s > pol.inbox_messages_days * 86400.0:
                evs = await self.storage.events.list(r.run_id, after_seq=0)
                has_unpurged_inbox = any(
                    (ev.type == "run_started" or (ev.data or {}).get("node_type") == "inbox_trigger")
                    and any(k in (ev.data or {}) and (ev.data or {})[k] != "[inbox message expired]" for k in _INBOX_EVENT_KEYS)
                    for ev in evs
                )
                if has_unpurged_inbox:
                    purge_inbox.append(r)

        # ------------------------------------------------------------------ 2. Evaluate KB documents
        kb_store = knowledge_store_for(self.storage)
        for kb in await kb_store.list_kbs():
            kb_days = settings.global_policy.kb_documents_days
            if len(kb.allowed_flows) == 1:
                fid = kb.allowed_flows[0]
                if fid in settings.per_flow and settings.per_flow[fid].kb_documents_days is not None:
                    kb_days = settings.per_flow[fid].kb_documents_days
            if kb_days is None:
                continue
            for doc in await kb_store.list_docs(kb.id):
                if (now_ts - float(doc.uploaded_at)) > kb_days * 86400.0:
                    delete_kb_docs.append((kb.id, doc.id))

        total = len(delete_runs) + len(purge_run_data) + len(purge_inbox) + len(delete_kb_docs)

        # ------------------------------------------------------------------ 3. Audit BEFORE deleting (fail closed)
        audit_seq: Optional[int] = None
        if self.audit is not None and (total > 0 or force_audit):
            entry = await self.audit.record(
                "retention.sweep",
                "retention",
                "global",
                outcome="ok",
                actor=actor,
                source=source,
                details={
                    "runs_deleted": len(delete_runs),
                    "run_data_purged": len(purge_run_data),
                    "inbox_purged": len(purge_inbox),
                    "kb_documents_deleted": len(delete_kb_docs),
                    "total_affected": total,
                },
            )
            audit_seq = entry.get("seq")

        # ------------------------------------------------------------------ 4. Apply deletions & purges
        rev_store = review_store_for(self.storage)
        apr_store = approval_store_for(self.storage)
        review_docs = await rev_store.items.list() if delete_runs or purge_run_data else []
        approval_msgs = await apr_store.messages.list() if delete_runs else []

        for rid in delete_runs:
            if hasattr(self.storage.events, "delete_run"):
                await self.storage.events.delete_run(rid)
            if hasattr(self.storage.checkpoints, "delete_run"):
                await self.storage.checkpoints.delete_run(rid)
            if hasattr(self.storage.runs, "delete"):
                await self.storage.runs.delete(rid)
            for rd in review_docs:
                if rd.get("run_id") == rid and rd.get("id"):
                    await rev_store.items.delete(rd["id"])
            for am in approval_msgs:
                if am.get("run_id") == rid and am.get("id"):
                    await apr_store.messages.delete(am["id"])

        for r in purge_run_data:
            new_run = r.model_copy(
                update={
                    "outputs": {"_retention_purged": True},
                    "error": None,
                    "flow_snapshot": None,
                }
            )
            await self.storage.runs.put(new_run)
            evs = await self.storage.events.list(r.run_id, after_seq=0)
            if evs and hasattr(self.storage.events, "replace_run_events"):
                new_evs = []
                any_ev_changed = False
                for ev in evs:
                    nd, ch = _purge_event_data(ev.data, _EVENT_PAYLOAD_KEYS, "[expired by retention]")
                    if ch:
                        any_ev_changed = True
                        new_evs.append(ev.model_copy(update={"data": nd}))
                    else:
                        new_evs.append(ev)
                if any_ev_changed:
                    await self.storage.events.replace_run_events(r.run_id, new_evs)
            if hasattr(self.storage.checkpoints, "delete_run"):
                await self.storage.checkpoints.delete_run(r.run_id)
            for rd in review_docs:
                if rd.get("run_id") == r.run_id and rd.get("id"):
                    await rev_store.items.update(
                        rd["id"],
                        lambda d: {
                            **d,
                            "input_text": "[expired by retention]",
                            "output_text": "[expired by retention]",
                            "corrected_output": None,
                        },
                    )

        for r in purge_inbox:
            evs = await self.storage.events.list(r.run_id, after_seq=0)
            if evs and hasattr(self.storage.events, "replace_run_events"):
                new_evs = []
                any_ev_changed = False
                for ev in evs:
                    if ev.type == "run_started" or (ev.data or {}).get("node_type") == "inbox_trigger":
                        nd, ch = _purge_event_data(ev.data, _INBOX_EVENT_KEYS, "[inbox message expired]")
                        if ch:
                            any_ev_changed = True
                            new_evs.append(ev.model_copy(update={"data": nd}))
                            continue
                    new_evs.append(ev)
                if any_ev_changed:
                    await self.storage.events.replace_run_events(r.run_id, new_evs)

        for kb_id, doc_id in delete_kb_docs:
            await kb_store.delete_doc(kb_id, doc_id)

        updated_settings = settings.model_copy(update={"last_sweep_at": now_ts})
        await self.store.put_retention(updated_settings)

        return RetentionSweepResult(
            ran_at=_iso(now_ts),
            runs_deleted=len(delete_runs),
            run_data_purged=len(purge_run_data),
            inbox_purged=len(purge_inbox),
            kb_documents_deleted=len(delete_kb_docs),
            total_affected=total,
            audit_seq=audit_seq,
        )

    async def run_if_due(self, now: Optional[float] = None) -> Optional[RetentionSweepResult]:
        now_ts = now if now is not None else self.clock()
        settings = await self.get_settings()
        if not settings.enabled:
            return None
        if settings.last_sweep_at is not None and (now_ts - settings.last_sweep_at) < settings.sweep_interval_seconds:
            return None
        try:
            return await self.run_sweep(now=now_ts, actor="scheduler", source="scheduler")
        except Exception as exc:
            logger.warning("Scheduled retention sweep failed: %s", type(exc).__name__)
            return None
