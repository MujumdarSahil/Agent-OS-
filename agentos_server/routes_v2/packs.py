"""5.3: packs v2 (/api/v2/packs, /api/v2/pack-policy, /api/v2/pack-trust, /api/v2/prompt-templates).

Uploads are the raw zip as the request body (application/zip or octet-stream), streamed with a size cap. Options are
query parameters. Every state change is audited before it is applied (fail closed: 503 without an audit log).
Roles: route capability in permissions_table.py (read / build / admin); the service adds the finer checks
(unknown / unsigned packs and uninstalling approved policy need an admin; proposals and trust store are admin only).
"""

from __future__ import annotations

import base64
import time
from typing import Any, Literal, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from agentos.packs.reader import MAX_TOTAL_BYTES, PackReadError
from agentos.packs.service import PackError, PackService
from agentos.packs.signing import parse_public_key
from agentos.packs.store import TrustedKey
from agentos_server.audit_support import audit

router = APIRouter(tags=["v2-packs"])
Confidentiality = Literal["public", "internal", "confidential", "secret"]


def _svc(request: Request) -> PackService:
    svc = getattr(request.app.state, "packs", None)
    if svc is None:
        raise HTTPException(status_code=503, detail="packs are not available on this server")
    return svc


def _who(request: Request) -> tuple[Optional[str], Optional[str]]:
    p = getattr(request.state, "principal", None)
    if p is None:
        return None, None
    return (p.username or p.actor_id or p.kind), p.role


def _auditor(request: Request) -> Any:
    async def _a(action: str, target_type: str, target_id: str, *, outcome: str = "ok",
                 details: Optional[dict[str, Any]] = None) -> Any:
        return await audit(request, action, target_type, target_id, outcome=outcome, details=details)
    return _a


async def _body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_TOTAL_BYTES:
        raise HTTPException(status_code=413, detail=f"too_large: the upload is above {MAX_TOTAL_BYTES} bytes")
    parts: list[bytes] = []
    size = 0
    async for piece in request.stream():
        size += len(piece)
        if size > MAX_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail=f"too_large: the upload is above {MAX_TOTAL_BYTES} bytes")
        parts.append(piece)
    return b"".join(parts)


async def _run(request: Request, action: str, target: str, coro: Any) -> Any:
    """PackError / PackReadError -> HTTP, with the refusal audited (no pack content in the entry)."""
    try:
        return await coro
    except PackReadError as e:
        await audit(request, action, "pack", target, outcome="refused", details={"code": e.code})
        raise HTTPException(status_code=400, detail={"error": str(e), "code": e.code}) from None
    except PackError as e:
        if e.status in (400, 403, 409):
            await audit(request, action, "pack", target, outcome="refused",
                        details={"reason": str(e)[:200], "status": e.status})
        raise HTTPException(status_code=e.status, detail={"error": str(e), **e.data}) from None


# ================================================================================================ packs

@router.get("/packs")
async def list_packs(request: Request) -> list[dict[str, Any]]:
    svc = _svc(request)
    out = []
    for p in await svc.ctx.store.list_packs():
        entries = await svc.ctx.store.entries(p.id)
        out.append({"id": p.id, "name": p.name, "version": p.version, "publisher": p.publisher,
                    "signature": p.signature, "flows": p.flows, "templates": p.templates, "kb_id": p.kb_id,
                    "mcp_servers": p.mcp_servers, "installed_by": p.installed_by, "installed_ts": p.installed_ts,
                    "upgraded_ts": p.upgraded_ts, "setup": p.setup,
                    "proposals": {s: sum(1 for e in entries if e.state == s)
                                  for s in ("pending", "approved", "rejected", "deactivated")}})
    return out


@router.post("/packs/preview")
async def preview(request: Request) -> dict[str, Any]:
    data = await _body(request)
    return await _run(request, "pack.preview", "upload", _svc(request).preview(data))


@router.post("/packs/install", status_code=201)
async def install(request: Request, confirm_unverified: bool = False,
                  kb_confidentiality: Confidentiality = "internal") -> dict[str, Any]:
    data = await _body(request)
    actor, role = _who(request)
    rec = await _run(request, "pack.install", "upload", _svc(request).install(
        data, actor=actor, role=role, audit=_auditor(request), confirm_unverified=confirm_unverified,
        kb_confidentiality=kb_confidentiality))
    return rec.model_dump(mode="json")


class ExportBody(BaseModel):
    flow_id: str
    pack_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    version: str = "1.0.0"
    publisher: str = Field(min_length=1, max_length=200)
    name: Optional[str] = None
    description: str = ""


@router.post("/packs/export")
async def export(body: ExportBody, request: Request) -> Response:
    svc = _svc(request)
    await audit(request, "pack.export", "flow", body.flow_id, details={"pack_id": body.pack_id})
    data = await _run(request, "pack.export", body.flow_id, svc.export_flow(
        body.flow_id, pack_id=body.pack_id, version=body.version, publisher=body.publisher, name=body.name,
        description=body.description))
    return Response(content=data, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{body.pack_id}-{body.version}.agentpack"'})


@router.post("/packs/import-skill")
async def import_skill(request: Request, pack_id: Optional[str] = None) -> dict[str, Any]:
    """Part B: an Agent Skills zip -> an UNSIGNED pack v2 draft (not installed here) + its preview."""
    from agentos.packs.skill_import import import_skill as do_import

    data = await _body(request)
    svc = _svc(request)

    async def go() -> dict[str, Any]:
        res = do_import(data, pack_id=pack_id)
        pv = await svc.preview(res.pack_bytes)
        return {"preview": pv, "report": res.report,
                "pack_base64": base64.b64encode(res.pack_bytes).decode("ascii")}

    out = await _run(request, "pack.import_skill", "upload", go())
    await audit(request, "pack.import_skill", "pack", out["preview"]["manifest"]["id"], details={
        "findings": len(out["report"].get("findings", [])), "scripts": len(out["report"].get("scripts", []))})
    return out


# ================================================================================================ official gallery (5.4)

@router.get("/packs/official")
async def list_official(request: Request) -> list[dict[str, Any]]:
    from agentos.packs.official import list_official_packs

    svc = _svc(request)
    installed = {p.id: p.version for p in await svc.ctx.store.list_packs()}
    keys = [k.model_dump() for k in await svc.ctx.store.trusted_keys()]
    return list_official_packs(trusted_keys=keys, installed_versions=installed)


@router.post("/packs/official/{pack_id}/preview")
async def preview_official(pack_id: str, request: Request) -> dict[str, Any]:
    from agentos.packs.official import get_official_pack_bytes

    try:
        data = get_official_pack_bytes(pack_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"official pack {pack_id!r} not found") from None
    return await _run(request, "pack.preview", f"official:{pack_id}", _svc(request).preview(data))


@router.post("/packs/official/{pack_id}/install", status_code=201)
async def install_official(pack_id: str, request: Request, confirm_unverified: bool = False,
                           kb_confidentiality: Confidentiality = "internal") -> dict[str, Any]:
    from agentos.packs.official import get_official_pack_bytes

    try:
        data = get_official_pack_bytes(pack_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"official pack {pack_id!r} not found") from None
    actor, role = _who(request)
    rec = await _run(request, "pack.install", f"official:{pack_id}", _svc(request).install(
        data, actor=actor, role=role, audit=_auditor(request), confirm_unverified=confirm_unverified,
        kb_confidentiality=kb_confidentiality))
    return rec.model_dump(mode="json")


@router.get("/packs/{pack_id}")
async def get_pack(pack_id: str, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    p = await svc.ctx.store.get_pack(pack_id)
    if p is None:
        raise HTTPException(status_code=404, detail="pack not installed")
    return {**p.model_dump(mode="json"),
            "proposals": [e.model_dump(mode="json") for e in await svc.ctx.store.entries(pack_id)]}


@router.post("/packs/{pack_id}/upgrade-preview")
async def upgrade_preview(pack_id: str, request: Request) -> dict[str, Any]:
    data = await _body(request)
    pv = await _run(request, "pack.preview", pack_id, _svc(request).preview(data))
    if pv["manifest"]["id"] != pack_id:
        raise HTTPException(status_code=400, detail="the upload is a different pack")
    return pv


@router.post("/packs/{pack_id}/upgrade")
async def upgrade(pack_id: str, request: Request, confirm_unverified: bool = False,
                  reapprove: list[str] = Query(default_factory=list),
                  kb_confidentiality: Confidentiality = "internal") -> dict[str, Any]:
    data = await _body(request)
    actor, role = _who(request)
    svc = _svc(request)
    pack, _ = await _run(request, "pack.upgrade", pack_id, svc.load(data))
    if pack.manifest.id != pack_id:
        raise HTTPException(status_code=400, detail="the upload is a different pack")
    rec = await _run(request, "pack.upgrade", pack_id, svc.upgrade(
        data, actor=actor, role=role, audit=_auditor(request), reapprove=reapprove,
        confirm_unverified=confirm_unverified, kb_confidentiality=kb_confidentiality))
    return rec.model_dump(mode="json")


@router.get("/packs/{pack_id}/uninstall-preview")
async def uninstall_preview(pack_id: str, request: Request) -> dict[str, Any]:
    return await _run(request, "pack.uninstall", pack_id, _svc(request).uninstall_preview(pack_id))


@router.delete("/packs/{pack_id}")
async def uninstall(pack_id: str, request: Request) -> dict[str, Any]:
    actor, role = _who(request)
    return await _run(request, "pack.uninstall", pack_id, _svc(request).uninstall(
        pack_id, actor=actor, role=role, audit=_auditor(request)))


@router.get("/packs/{pack_id}/models")
async def model_options(pack_id: str, request: Request) -> list[dict[str, Any]]:
    return await _run(request, "pack.setup", pack_id, _svc(request).model_options(pack_id))


class SetupBody(BaseModel):
    secrets: dict[str, str] = Field(default_factory=dict)  # name -> value (stored in the vault, never echoed)
    models: dict[str, str] = Field(default_factory=dict)  # "<flow>.<node>" -> model id
    connections: dict[str, str] = Field(default_factory=dict)  # provider -> connection id
    run_tests: bool = True


@router.post("/packs/{pack_id}/setup")
async def setup(pack_id: str, body: SetupBody, request: Request) -> dict[str, Any]:
    actor, role = _who(request)
    return await _run(request, "pack.setup", pack_id, _svc(request).setup(
        pack_id, actor=actor, role=role, audit=_auditor(request), secrets=body.secrets, models=body.models,
        connections=body.connections, run_tests=body.run_tests))


@router.post("/packs/{pack_id}/tests")
async def run_tests(pack_id: str, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    await audit(request, "pack.tests", "pack", pack_id)
    return await _run(request, "pack.tests", pack_id, svc.run_tests(pack_id))


# ================================================================================================ policy proposals

@router.get("/pack-policy")
async def list_policy(request: Request, state: Optional[str] = None) -> list[dict[str, Any]]:
    out = [e.model_dump(mode="json") for e in await _svc(request).ctx.store.entries()]
    return [e for e in out if state is None or e["state"] == state]


@router.post("/pack-policy/{entry_id}/approve")
async def approve_entry(entry_id: str, request: Request) -> dict[str, Any]:
    actor, role = _who(request)
    e = await _run(request, "pack.policy.approve", entry_id, _svc(request).decide_entry(
        entry_id, True, actor=actor, role=role, audit=_auditor(request)))
    return e.model_dump(mode="json")


@router.post("/pack-policy/{entry_id}/reject")
async def reject_entry(entry_id: str, request: Request) -> dict[str, Any]:
    actor, role = _who(request)
    e = await _run(request, "pack.policy.reject", entry_id, _svc(request).decide_entry(
        entry_id, False, actor=actor, role=role, audit=_auditor(request)))
    return e.model_dump(mode="json")


# ================================================================================================ trust store

@router.get("/pack-trust")
async def list_trust(request: Request) -> list[dict[str, Any]]:
    return [k.model_dump(mode="json") for k in await _svc(request).ctx.store.trusted_keys(include_removed=True)]


class TrustBody(BaseModel):
    publisher: str = Field(min_length=1, max_length=200)
    public_key: str = Field(min_length=1, max_length=200)


@router.post("/pack-trust", status_code=201)
async def add_trust(body: TrustBody, request: Request) -> dict[str, Any]:
    try:
        raw, fp = parse_public_key(body.public_key)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from None
    actor, _ = _who(request)
    await audit(request, "pack.trust.add", "pack_key", fp, details={"publisher": body.publisher})
    k = TrustedKey(id=fp, publisher=body.publisher, public_key=base64.b64encode(raw).decode("ascii"),
                   added_by=actor)
    await _svc(request).ctx.store.put_key(k)
    return k.model_dump(mode="json")


@router.delete("/pack-trust/{fingerprint}")
async def remove_trust(fingerprint: str, request: Request) -> dict[str, Any]:
    store = _svc(request).ctx.store
    k = await store.get_key(fingerprint)
    if k is None:
        raise HTTPException(status_code=404, detail="no such key")
    actor, _ = _who(request)
    await audit(request, "pack.trust.remove", "pack_key", fingerprint, details={"publisher": k.publisher})
    k = k.model_copy(update={"active": False, "removed_by": actor, "removed_ts": time.time()})
    await store.put_key(k)
    return k.model_dump(mode="json")


# ================================================================================================ templates

@router.get("/prompt-templates")
async def list_templates(request: Request) -> list[dict[str, Any]]:
    return [t.model_dump(mode="json") for t in await _svc(request).ctx.store.list_templates()]
