"""Milestone 6.3 compliance routes (/api/v2/compliance): admin-only.

- GET  /api/v2/compliance/data-map          Per-flow or org-wide data map (JSON)
- GET  /api/v2/compliance/data-map/export   Export data map (JSON or CSV)
- GET  /api/v2/compliance/report            Local compliance evidence report (JSON, HTML, PDF)
- GET  /api/v2/compliance/retention         Get global + per-flow retention settings
- PUT  /api/v2/compliance/retention         Update retention settings (audited before apply)
- POST /api/v2/compliance/retention/run     Trigger retention sweep manually (audited)
- POST /api/v2/compliance/erasure/preview   Scan stores for identifier occurrences (no identifier audited/logged)
- POST /api/v2/compliance/erasure/execute   Confirm and execute erasure (audits salted hash + item count only)
"""

from __future__ import annotations

import os
from typing import Any, Dict, Literal, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from agentos.governance.audit import AuditUnavailable
from agentos.governance.compliance.datamap import build_data_map, data_map_to_csv, data_map_to_json
from agentos.governance.compliance.erasure import ErasureService, salted_identifier_hash
from agentos.governance.compliance.models import FlowRetentionOverride, RetentionPolicy, RetentionSettings
from agentos.governance.compliance.report import build_compliance_report, render_report_html, render_report_pdf
from agentos.governance.compliance.retention import RetentionService
from agentos.governance.compliance.store import compliance_store_for
from agentos.engine.flows.policy import SecurityPolicy
from agentos_server.audit_support import AUDIT_503, actor_of, audit, source_of

router = APIRouter(prefix="/compliance", tags=["v2-compliance"])


class RetentionUpdateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: Optional[bool] = None
    sweep_interval_seconds: Optional[int] = Field(default=None, ge=60, le=86400)
    global_policy: Optional[RetentionPolicy] = None
    per_flow: Optional[Dict[str, FlowRetentionOverride]] = None


class ErasureRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: str = Field(..., min_length=3, max_length=320)
    confirm: bool = False


def _policy(request: Request) -> SecurityPolicy:
    return getattr(request.app.state, "security_policy", None) or SecurityPolicy()


def _retention_svc(request: Request) -> RetentionService:
    svc = getattr(request.app.state, "retention", None)
    if svc is not None:
        return svc
    return RetentionService(
        request.app.state.storage,
        compliance_store_for(request.app.state.storage),
        audit_log=getattr(request.app.state, "audit", None),
    )


def _erasure_svc(request: Request) -> ErasureService:
    svc = getattr(request.app.state, "erasure", None)
    if svc is not None:
        return svc
    return ErasureService(
        request.app.state.storage,
        audit_log=getattr(request.app.state, "audit", None),
        master_key=_erasure_key(request),
    )


def _erasure_key(request: Request):
    """6.6a: the current workspace's data key handle (the same key its ErasureService hashes with)."""
    keys = getattr(request.app.state, "keys", None)
    if keys is not None:
        from agentos.security.workspaces.context import current_workspace_or_none

        return keys.handle(current_workspace_or_none() or "default")
    mk = getattr(request.app.state, "master_key", None)
    return mk.key if mk is not None else None


def _deterministic_ts() -> Optional[str]:
    if os.environ.get("AGENTOS_MOCK_LLM") == "1":
        # Allow callers to override via query/header; otherwise live UTC ISO is used
        return None
    return None


@router.get("/data-map")
async def get_data_map(
    request: Request,
    flow_id: Optional[str] = Query(None, max_length=128),
    version: Optional[int] = Query(None, ge=1),
) -> Dict[str, Any]:
    dm = await build_data_map(
        request.app.state.storage,
        policy=_policy(request),
        flow_id=flow_id,
        version=version,
    )
    return dm.model_dump(mode="json")


@router.get("/data-map/export")
async def export_data_map(
    request: Request,
    format: Literal["json", "csv"] = Query("json"),
    flow_id: Optional[str] = Query(None, max_length=128),
    version: Optional[int] = Query(None, ge=1),
) -> Response:
    dm = await build_data_map(
        request.app.state.storage,
        policy=_policy(request),
        flow_id=flow_id,
        version=version,
    )
    suffix = f"-{flow_id}" if flow_id else ""
    if format == "csv":
        return PlainTextResponse(
            data_map_to_csv(dm),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="agentos-data-map{suffix}.csv"'},
        )
    return Response(
        content=data_map_to_json(dm),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="agentos-data-map{suffix}.json"'},
    )


@router.get("/report")
async def get_compliance_report(
    request: Request,
    since: Optional[str] = Query(None, max_length=40),
    until: Optional[str] = Query(None, max_length=40),
    format: Literal["json", "html", "pdf"] = Query("json"),
    generated_at: Optional[str] = Query(None, max_length=40),
) -> Response:
    app_state = request.app.state
    storage = app_state.storage
    mode = "platform" if getattr(storage, "backend", "file") == "mongo" else "standalone"
    report = await build_compliance_report(
        storage=storage,
        audit_log=getattr(app_state, "audit", None),
        policy=_policy(request),
        access_service=getattr(app_state, "access", None),
        sandbox_service=getattr(app_state, "sandbox", None),
        separation_of_duties=bool(getattr(app_state, "separation_of_duties", False)),
        since=since,
        until=until,
        generated_at=generated_at,
        mode=mode,
    )
    if format == "html":
        return HTMLResponse(
            content=render_report_html(report),
            headers={"Content-Disposition": 'attachment; filename="agentos-compliance-report.html"'},
        )
    if format == "pdf":
        return Response(
            content=render_report_pdf(report),
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="agentos-compliance-report.pdf"'},
        )
    return Response(
        content=report.model_dump_json(indent=2),
        media_type="application/json; charset=utf-8",
    )


@router.get("/retention")
async def get_retention_settings(request: Request) -> Dict[str, Any]:
    return (await _retention_svc(request).get_settings()).model_dump(mode="json")


@router.put("/retention")
async def update_retention_settings(body: RetentionUpdateBody, request: Request) -> Dict[str, Any]:
    svc = _retention_svc(request)
    cur = await svc.get_settings()
    updates: Dict[str, Any] = {"updated_by": actor_of(request)}
    if body.enabled is not None:
        updates["enabled"] = body.enabled
    if body.sweep_interval_seconds is not None:
        updates["sweep_interval_seconds"] = body.sweep_interval_seconds
    if body.global_policy is not None:
        updates["global_policy"] = body.global_policy
    if body.per_flow is not None:
        updates["per_flow"] = body.per_flow
    new_settings = cur.model_copy(update=updates)

    await audit(
        request,
        "retention.settings.update",
        "retention",
        "global",
        details={
            "enabled": new_settings.enabled,
            "run_data_days": new_settings.global_policy.run_data_days,
            "runs_days": new_settings.global_policy.runs_days,
            "inbox_messages_days": new_settings.global_policy.inbox_messages_days,
            "kb_documents_days": new_settings.global_policy.kb_documents_days,
            "per_flow_count": len(new_settings.per_flow),
        },
    )
    saved = await svc.update_settings(new_settings)
    return saved.model_dump(mode="json")


@router.post("/retention/run")
async def run_retention_sweep(request: Request) -> Dict[str, Any]:
    svc = _retention_svc(request)
    if getattr(request.app.state, "audit", None) is None:
        raise HTTPException(status_code=503, detail=AUDIT_503)
    try:
        res = await svc.run_sweep(
            actor=actor_of(request),
            source=source_of(request),
            force_audit=True,
        )
    except AuditUnavailable:
        raise HTTPException(status_code=503, detail=AUDIT_503) from None
    return res.model_dump(mode="json")


@router.post("/erasure/preview")
async def preview_erasure(body: ErasureRequestBody, request: Request) -> Dict[str, Any]:
    svc = _erasure_svc(request)
    try:
        preview = await svc.preview(body.identifier)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from None

    # Audit preview with salted hash + counts ONLY (never the raw identifier)
    digest = salted_identifier_hash(body.identifier, _erasure_key(request))
    await audit(
        request,
        "erasure.preview",
        "erasure",
        f"erasure_{digest[:16]}",
        details={
            "identifier_sha256": digest,
            "total_matches": preview.total_matches,
            "stores": preview.by_store,
        },
    )
    return preview.model_dump(mode="json")


@router.post("/erasure/execute")
async def execute_erasure(body: ErasureRequestBody, request: Request) -> Dict[str, Any]:
    if not body.confirm:
        raise HTTPException(status_code=400, detail="Explicit confirmation (confirm=true) is required to perform erasure")
    if getattr(request.app.state, "audit", None) is None:
        raise HTTPException(status_code=503, detail=AUDIT_503)
    svc = _erasure_svc(request)
    try:
        res = await svc.execute(
            body.identifier,
            actor=actor_of(request),
            source=source_of(request),
        )
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from None
    except AuditUnavailable:
        raise HTTPException(status_code=503, detail=AUDIT_503) from None
    return res.model_dump(mode="json")
