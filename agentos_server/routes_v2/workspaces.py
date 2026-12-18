"""6.5 workspaces: membership, the session's current workspace, and super-admin workspace management.

Routes (capabilities in agentos_server/permissions_table.py):
- ``GET  /workspaces`` (self): the caller's workspaces with their role in each, and the current one.
- ``POST /auth/workspace`` (self, browser session only): explicit switch; audited in the instance chain.
- ``GET/PUT/DELETE /workspace/members`` (admin of the CURRENT workspace): members by EXACT username or email (owner
  decision: no instance-wide user listing; an unknown user and a user of another workspace answer the same).
- ``/super/*`` (super_admin: session of a flagged user): create / list / archive workspaces, bootstrap a member,
  read and verify the instance audit chain. Super-admin grants no data access inside a workspace.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from agentos.security.access.permissions import ROLES
from agentos.security.access.service import AccessError, Conflict, NotFound
from agentos.governance.audit import AuditUnavailable
from agentos.security.workspaces.ids import DEFAULT_WORKSPACE, InvalidWorkspaceId, validate_workspace_id
from agentos.security.workspaces.root import WorkspaceExists
from agentos_server.audit_support import AUDIT_503, actor_of, audit, source_of

router = APIRouter(tags=["v2-workspaces"])

_NOT_FOUND = "Workspace not found"  # unknown, archived and not-a-member look the same


def _p(request: Request) -> Any:
    p = getattr(request.state, "principal", None)
    if p is None or p.user_id is None:
        raise HTTPException(status_code=403, detail="Log in as a user (the legacy local token has no workspaces)")
    return p


async def _system_audit(request: Request, action: str, target_type: str, target_id: str, *,
                        details: Optional[dict[str, Any]] = None) -> None:
    """Write to the instance audit chain BEFORE the change (fail closed: 503 and nothing is applied)."""
    log = getattr(request.app.state, "system_audit", None)
    if log is None:
        raise HTTPException(status_code=503, detail=AUDIT_503)
    try:
        await log.record(action, target_type, target_id, details=details, actor=actor_of(request),
                         source=source_of(request))
    except AuditUnavailable:
        raise HTTPException(status_code=503, detail=AUDIT_503) from None


async def _active(request: Request, workspace_id: str) -> Optional[dict[str, Any]]:
    doc = await request.app.state.workspaces.registry.get(workspace_id)
    return doc if doc is not None and doc.get("status", "active") == "active" else None


def _role(role: Any) -> str:
    if role not in ROLES:
        raise HTTPException(status_code=400, detail=f"Role must be one of: {', '.join(ROLES)}")
    return role


# ------------------------------------------------------------------ the caller's workspaces


@router.get("/workspaces")
async def my_workspaces(request: Request) -> dict[str, Any]:
    p = _p(request)
    svc = request.app.state.access
    user = await svc.get_user(p.user_id)
    out = []
    for m in await svc.memberships_of(p.user_id):
        doc = await _active(request, m["workspace_id"])
        role = await svc.role_in(user, m["workspace_id"]) if user else None
        if doc is None or role is None:
            continue
        out.append({"id": doc["id"], "name": doc.get("name") or doc["id"], "role": role,
                    "current": doc["id"] == p.workspace_id})
    return {"workspaces": out, "current": p.workspace_id, "bound_by": p.kind}


class SwitchBody(BaseModel):
    workspace_id: str


@router.post("/auth/workspace")
async def switch_workspace(body: SwitchBody, request: Request) -> dict[str, Any]:
    """Explicit switch of the browser session's current workspace (a PAT stays bound to its own workspace)."""
    p = _p(request)
    if p.kind != "session" or not p.session_hash:
        raise HTTPException(status_code=400, detail="API tokens are bound to one workspace; create a token there")
    svc = request.app.state.access
    try:
        ws = validate_workspace_id(body.workspace_id)
    except InvalidWorkspaceId:
        raise HTTPException(status_code=404, detail=_NOT_FOUND) from None
    user = await svc.get_user(p.user_id)
    if await _active(request, ws) is None or user is None or await svc.role_in(user, ws) is None:
        raise HTTPException(status_code=404, detail=_NOT_FOUND)
    await _system_audit(request, "workspace.switch", "workspace", ws, details={"from": p.workspace_id})
    try:
        await svc.switch_workspace(p.session_hash, p.user_id, ws)
    except NotFound:
        raise HTTPException(status_code=404, detail=_NOT_FOUND) from None
    return {"current": ws, "role": await svc.role_in(user, ws)}


# ------------------------------------------------------------------ members of the current workspace (its admins)


class MemberBody(BaseModel):
    user: str  # exact username or email
    role: str


@router.get("/workspace/members")
async def list_members(request: Request) -> dict[str, Any]:
    p = _p(request)
    return {"workspace_id": p.workspace_id, "members": await request.app.state.access.members_of(p.workspace_id)}


@router.put("/workspace/members")
async def set_member(body: MemberBody, request: Request) -> dict[str, Any]:
    p = _p(request)
    role = _role(body.role)
    svc = request.app.state.access
    user = await svc.find_member_candidate(body.user)
    if user is None:
        raise HTTPException(status_code=404, detail="No active user with that exact username or email")
    old = await svc.membership(p.workspace_id, user["id"])
    await audit(request, "workspace.member.set", "user", user["id"],
                details={"workspace_id": p.workspace_id, "role": role, "added": old is None})
    try:
        await svc.set_member(p.workspace_id, user["id"], role, by=p.actor)
    except NotFound:
        raise HTTPException(status_code=404, detail="No active user with that exact username or email") from None
    except AccessError as e:  # Conflict (last admin) -> 409; other validation -> 400
        raise HTTPException(status_code=409 if isinstance(e, Conflict) else 400, detail=str(e)) from None
    return {"user_id": user["id"], "username": user["username"], "role": role, "workspace_id": p.workspace_id}


@router.delete("/workspace/members/{user_id}")
async def remove_member(user_id: str, request: Request) -> dict[str, Any]:
    p = _p(request)
    svc = request.app.state.access
    if await svc.membership(p.workspace_id, user_id) is None:
        raise HTTPException(status_code=404, detail="Not a member of this workspace")
    await audit(request, "workspace.member.remove", "user", user_id, details={"workspace_id": p.workspace_id})
    try:
        await svc.remove_member(p.workspace_id, user_id)
    except Conflict as e:
        raise HTTPException(status_code=409, detail=str(e)) from None
    return {"removed": True, "user_id": user_id, "workspace_id": p.workspace_id}


# ------------------------------------------------------------------ super-admin (instance)


class CreateWorkspaceBody(BaseModel):
    id: str
    name: str = ""
    admin: Optional[str] = None  # exact username / email of the first workspace admin


class StatusBody(BaseModel):
    status: str


@router.get("/super/workspaces")
async def super_list(request: Request) -> dict[str, Any]:
    svc = request.app.state.access
    members = await svc.store.members.list()
    out = []
    for d in await request.app.state.workspaces.registry.list(include_archived=True):
        out.append({**d, "members": sum(1 for m in members if m.get("workspace_id") == d["id"])})
    return {"workspaces": out}


@router.post("/super/workspaces", status_code=201)
async def super_create(body: CreateWorkspaceBody, request: Request) -> dict[str, Any]:
    p = _p(request)
    try:
        ws = validate_workspace_id(body.id)
    except InvalidWorkspaceId as e:
        raise HTTPException(status_code=400, detail=str(e)) from None
    svc = request.app.state.access
    admin = await svc.find_member_candidate(body.admin) if body.admin else None
    if body.admin and admin is None:
        raise HTTPException(status_code=404, detail="No active user with that exact username or email")
    registry = request.app.state.workspaces.registry
    if await registry.get(ws) is not None or ws == DEFAULT_WORKSPACE:
        raise HTTPException(status_code=409, detail="A workspace with this id already exists")
    await _system_audit(request, "workspace.create", "workspace", ws,
                        details={"name": body.name.strip()[:80], "admin": admin["id"] if admin else None})
    keys = getattr(request.app.state, "keys", None)
    if keys is not None:
        # 6.6a: in KMS mode the new workspace gets its own fresh data key, wrapped by the external key, before any of
        # its data exists (KMS unavailable -> 503, no workspace created)
        await keys.ensure_scope(ws, by=p.actor)
    try:
        doc = await registry.create(ws, body.name, created_by=p.actor)
    except WorkspaceExists:
        raise HTTPException(status_code=409, detail="A workspace with this id already exists") from None
    if admin is not None:
        await svc.set_member(ws, admin["id"], "admin", by=p.actor)
    return doc


@router.put("/super/workspaces/{workspace_id}/status")
async def super_status(workspace_id: str, body: StatusBody, request: Request) -> dict[str, Any]:
    registry = request.app.state.workspaces.registry
    if body.status not in ("active", "archived"):
        raise HTTPException(status_code=400, detail="status must be active or archived")
    if workspace_id == DEFAULT_WORKSPACE:
        raise HTTPException(status_code=409, detail="Workspace 'default' cannot be archived")
    if await registry.get(workspace_id) is None:
        raise HTTPException(status_code=404, detail=_NOT_FOUND)
    await _system_audit(request, f"workspace.{'archive' if body.status == 'archived' else 'unarchive'}",
                        "workspace", workspace_id)
    return await registry.set_status(workspace_id, body.status)


@router.put("/super/workspaces/{workspace_id}/members")
async def super_member(workspace_id: str, body: MemberBody, request: Request) -> dict[str, Any]:
    """Bootstrap (or repair) a workspace: make an existing user a member, typically its first admin."""
    p = _p(request)
    role = _role(body.role)
    if await _active(request, workspace_id) is None:
        raise HTTPException(status_code=404, detail=_NOT_FOUND)
    svc = request.app.state.access
    user = await svc.find_member_candidate(body.user)
    if user is None:
        raise HTTPException(status_code=404, detail="No active user with that exact username or email")
    await _system_audit(request, "workspace.member.set", "workspace", workspace_id,
                        details={"user_id": user["id"], "role": role})
    try:
        await svc.set_member(workspace_id, user["id"], role, by=p.actor)
    except Conflict as e:
        raise HTTPException(status_code=409, detail=str(e)) from None
    return {"workspace_id": workspace_id, "user_id": user["id"], "role": role}


@router.get("/super/audit")
async def super_audit(request: Request, limit: int = 50, before_seq: Optional[int] = None) -> dict[str, Any]:
    log = request.app.state.system_audit
    try:
        page = await log.query(limit=limit, before_seq=before_seq)
        page["verify"] = await log.verify()
    except AuditUnavailable:
        raise HTTPException(status_code=503, detail=AUDIT_503) from None
    return page
