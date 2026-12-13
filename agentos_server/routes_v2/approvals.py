"""5.2 remote approvals API (docs/evidence/5.2.md). Permissions: agentos_server/permissions_table.py.

- POST /integrations/slack/interactions        slack_signed  Slack HTTP interactivity (signature, window, replay)
- GET/PUT /integrations/slack/config           admin         Slack app id, signing secret / app token (write-only)
- GET  /integrations/slack/links               self          my linked Slack identities
- POST /integrations/slack/links/start         self          Sign in with Slack (session only) -> authorize URL
- DELETE /integrations/slack/links/{link_id}   self          own link (admin: any); takes effect immediately
- GET  /integrations/slack/links/all           admin         every link
- POST /integrations/slack/links               admin         admin mapping (user <-> team + Slack user id)
- GET/PUT /flows/{flow_id}/approval-settings   read / build  approvers, expiry, channels (PUT changes audited)
- GET  /flows/{flow_id}/runs/{run_id}/approval-requests  read  where each request was sent / decided from
- POST /approvals/email/open                   approve       the email page: {ref} in the BODY (never a URL)
- POST /approvals/email/decide                 approve       consume {ref} + the shared decide path (CSRF)

Every change is audited BEFORE it applies. No response, log or audit entry carries a signing secret, app token,
email reference or Slack payload.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agentos.integrations.approvals.models import (
    APP_TOKEN_NAME,
    SIGNING_SECRET_NAME,
    ApprovalSettings,
    IdentityLink,
    link_id,
)
from agentos.integrations.approvals.store import approval_store_for
from agentos_server.approvals.dispatch import ApprovalChannelError, hash_ref
from agentos_server.approvals.socket_mode import socket_for_current
from agentos.security.workspaces.context import current_workspace as _cur_ws
from agentos_server.audit_support import audit

router = APIRouter(tags=["v2-approvals"])
NO_REFERRER = {"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}


def _store(request: Request) -> Any:
    return approval_store_for(request.app.state.storage)


def _p(request: Request) -> Any:
    return getattr(request.state, "principal", None)


def _now(request: Request) -> float:
    clock = getattr(request.app.state, "approvals_clock", None)
    return clock() if clock is not None else time.time()


# ---------------------------------------------------------------------------------------------- Slack transport

@router.post("/integrations/slack/interactions")
async def slack_interactions(request: Request) -> JSONResponse:
    from agentos_server.approvals.slack import http_interaction

    return await http_interaction(request)


@router.post("/integrations/slack/interactions/{workspace_id}")
async def slack_interactions_ws(workspace_id: str, request: Request) -> JSONResponse:
    """6.5: the Slack app of workspace ``workspace_id``. Runs bound to that workspace: ITS signing secret verifies the
    request and only its approval messages, links and runs can be reached (a request signed for another workspace's
    Slack app fails the signature check here). Unknown or archived: the same 404 as "not configured"."""
    from agentos.security.workspaces.context import bind_workspace
    from agentos.security.workspaces.ids import InvalidWorkspaceId, validate_workspace_id
    from agentos_server.approvals.slack import http_interaction

    try:
        ws = validate_workspace_id(workspace_id)
    except InvalidWorkspaceId:
        return JSONResponse({"detail": "Slack interactivity is not configured"}, status_code=404)
    doc = await request.app.state.workspaces.registry.get(ws)
    if doc is None or doc.get("status", "active") != "active":
        return JSONResponse({"detail": "Slack interactivity is not configured"}, status_code=404)
    with bind_workspace(ws):
        return await http_interaction(request)


# ---------------------------------------------------------------------------------------------- Slack config

class SlackConfigBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    app_id: Optional[str] = Field(default=None, max_length=64)
    socket_mode: bool = False
    allowed_team_ids: list[str] = Field(default_factory=list, max_length=20)
    signing_secret: Optional[str] = Field(default=None, min_length=8, max_length=200)  # write-only
    app_token: Optional[str] = Field(default=None, min_length=8, max_length=400)  # write-only


def _public_config(cfg: Any, request: Request) -> Dict[str, Any]:
    public = getattr(request.app.state, "public_url", None)
    return {"app_id": cfg.app_id, "socket_mode": cfg.socket_mode, "allowed_team_ids": cfg.allowed_team_ids,
            "signing_secret_set": bool(cfg.signing_secret_ref), "app_token_set": bool(cfg.app_token_ref),
            "interactivity_url": (f"{public}/api/v2/integrations/slack/interactions"
                                 + ("" if _cur_ws() == "default" else f"/{_cur_ws()}")) if public else None,
            "http_interactivity": bool(public and cfg.signing_secret_ref),
            "socket_mode_running": bool(socket_for_current(request.app))}  # 6.5: this workspace's client


@router.get("/integrations/slack/config")
async def get_slack_config(request: Request) -> Dict[str, Any]:
    return _public_config(await _store(request).slack_config(), request)


@router.put("/integrations/slack/config")
async def put_slack_config(body: SlackConfigBody, request: Request) -> Dict[str, Any]:
    store = _store(request)
    cfg = await store.slack_config()
    if body.app_id:
        oauth = getattr(request.app.state, "oauth", None)
        app = await oauth.store.get_app(body.app_id) if oauth is not None else None
        if app is None or app.provider != "slack":
            raise HTTPException(status_code=400, detail="app_id must be a Slack provider app (Settings > Connections)")
    for t in body.allowed_team_ids:
        if not t.isalnum() or not t.isupper():
            raise HTTPException(status_code=400, detail="Slack team ids look like T0123ABCD")
    await audit(request, "slack.config.update", "integration", "slack", details={
        "app_id": body.app_id, "socket_mode": body.socket_mode, "allowed_team_ids": body.allowed_team_ids,
        "signing_secret_changed": body.signing_secret is not None, "app_token_changed": body.app_token is not None})
    vault = request.app.state.vault
    p = _p(request)
    update: dict[str, Any] = {"app_id": body.app_id, "socket_mode": body.socket_mode,
                              "allowed_team_ids": body.allowed_team_ids, "updated_ts": _now(request),
                              "updated_by": p.actor if p else ""}
    if body.signing_secret is not None:
        await vault.put(SIGNING_SECRET_NAME, body.signing_secret, provider="slack")
        update["signing_secret_ref"] = SIGNING_SECRET_NAME
    if body.app_token is not None:
        await vault.put(APP_TOKEN_NAME, body.app_token, provider="slack")
        update["app_token_ref"] = APP_TOKEN_NAME
    cfg = cfg.model_copy(update=update)
    await store.put_slack_config(cfg)
    restart = getattr(request.app.state, "restart_slack_socket", None)
    if restart is not None:
        await restart()
    return _public_config(cfg, request)


# ---------------------------------------------------------------------------------------------- identity links

def _link_view(link: IdentityLink) -> Dict[str, Any]:
    return {"id": link.id, "team_id": link.team_id, "slack_user_id": link.slack_user_id, "user_id": link.user_id,
            "method": link.method, "linked_by": link.linked_by, "created_ts": link.created_ts}


@router.get("/integrations/slack/links")
async def my_links(request: Request) -> Dict[str, Any]:
    uid = getattr(_p(request), "user_id", None)
    links = await _store(request).links_of(uid) if uid else []
    return {"links": [_link_view(x) for x in links]}


@router.get("/integrations/slack/links/all")
async def all_links(request: Request) -> Dict[str, Any]:
    return {"links": [_link_view(x) for x in await _store(request).all_links()]}


class AdminLinkBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: str = Field(min_length=1, max_length=64)
    team_id: str
    slack_user_id: str


async def add_link(app: Any, *, user_id: str, team_id: str, slack_user_id: str, method: str, actor: str,
                   now: float, request: Optional[Request] = None) -> IdentityLink:
    """Shared by the admin mapping and the Sign in with Slack callback. Audited before it applies."""
    from agentos_server.audit_support import audit_best_effort

    store = approval_store_for(app.state.storage)
    try:
        link = IdentityLink(id=link_id(team_id, slack_user_id), team_id=team_id, slack_user_id=slack_user_id,
                            user_id=user_id, linked_by=actor, method=method, created_ts=now)  # type: ignore[arg-type]
    except ValidationError:
        raise HTTPException(status_code=400, detail="Slack ids look like T0123ABCD / U0123ABCD") from None
    existing = await store.get_link(link.id)
    details: dict[str, Any] = {"method": method, "team_id": team_id, "slack_user_id": slack_user_id}
    if existing is not None and existing.user_id != user_id:
        await audit_best_effort(app, "slack.link", "user", user_id, outcome="refused",
                                details={**details, "reason": "linked_to_another_user"}, actor=actor, source="ui")
        raise HTTPException(status_code=409, detail="This Slack account is already linked to another AgentOS user")
    if request is not None:
        await audit(request, "slack.link", "user", user_id, details=details, actor=actor)
    else:
        await audit_best_effort(app, "slack.link", "user", user_id, details=details, actor=actor, source="ui")
    if existing is None and not await store.add_link(link):
        raise HTTPException(status_code=409, detail="This Slack account was linked concurrently; reload")
    return link


@router.post("/integrations/slack/links")
async def admin_link(body: AdminLinkBody, request: Request) -> Dict[str, Any]:
    if await request.app.state.access.get_user(body.user_id) is None:
        raise HTTPException(status_code=404, detail="User not found")
    link = await add_link(request.app, user_id=body.user_id, team_id=body.team_id, slack_user_id=body.slack_user_id,
                          method="admin", actor=_p(request).actor, now=_now(request), request=request)
    return _link_view(link)


@router.delete("/integrations/slack/links/{lid}")
async def remove_link(lid: str, request: Request) -> Dict[str, Any]:
    p = _p(request)
    store = _store(request)
    link = await store.get_link(lid)
    if link is None or (p.role != "admin" and link.user_id != p.user_id):
        raise HTTPException(status_code=404, detail="Link not found")
    await audit(request, "slack.unlink", "user", link.user_id, details={"team_id": link.team_id,
                                                                        "slack_user_id": link.slack_user_id})
    await store.remove_link(lid)
    return {"removed": True}


@router.post("/integrations/slack/links/start")
async def start_link(request: Request) -> JSONResponse:
    """Sign in with Slack (OpenID Connect via the configured 5.1 Slack provider app). Browser sessions only."""
    from agentos_server.routes_v2.oauth import BIND_COOKIE, CALLBACK_PATH, _err

    p = _p(request)
    if p is None or p.kind != "session":
        raise HTTPException(status_code=400, detail="Linking needs a browser login session")
    cfg = await _store(request).slack_config()
    oauth = getattr(request.app.state, "oauth", None)
    if not cfg.app_id or oauth is None:
        raise HTTPException(status_code=400, detail="An admin must first choose the Slack app (Settings > "
                                                    "Integrations)")
    await audit(request, "slack.link.start", "user", p.user_id, details={"app_id": cfg.app_id})
    try:
        url, binding, _ = await oauth.start(cfg.app_id, "identity", "slack-identity", username=p.username,
                                            role=p.role, actor=p.actor, session_hash=p.session_hash)
    except Exception as e:
        raise _err(e) from None
    resp = JSONResponse({"authorize_url": url, "expires_in": 600})
    resp.set_cookie(BIND_COOKIE, binding, max_age=600, path=CALLBACK_PATH, httponly=True, samesite="lax",
                    secure=oauth.redirect_uri.startswith("https://"))
    return resp


# ---------------------------------------------------------------------------------------------- flow settings

@router.get("/flows/{flow_id}/approval-settings")
async def get_approval_settings(flow_id: str, request: Request) -> Dict[str, Any]:
    return (await _store(request).get_settings(flow_id)).model_dump()


@router.put("/flows/{flow_id}/approval-settings")
async def put_approval_settings(flow_id: str, payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    storage = request.app.state.storage
    if await storage.flows.get_draft(flow_id) is None and not await storage.flows.list_versions(flow_id):
        raise HTTPException(status_code=404, detail=f"Flow {flow_id!r} not found")
    clean = {k: v for k, v in payload.items() if k not in ("id", "updated_by", "updated_ts")}
    try:
        s = ApprovalSettings.model_validate({**clean, "id": flow_id, "updated_by": _p(request).actor,
                                             "updated_ts": _now(request)})
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=[{"loc": list(x["loc"]), "msg": x["msg"]}
                                                     for x in e.errors()]) from None
    access = request.app.state.access
    for uid in s.approvers.users:
        if await access.get_user(uid) is None:
            raise HTTPException(status_code=400, detail="approvers.users must be existing AgentOS user ids")
    try:
        await request.app.state.approval_dispatch.validate_settings(flow_id, s)
    except ApprovalChannelError as e:
        raise HTTPException(status_code=400, detail=str(e)) from None
    await audit(request, "approval.settings.update", "flow", flow_id, details={
        "approver_users": len(s.approvers.users), "approver_roles": s.approvers.roles,
        "expiry_minutes": s.expiry_minutes, "slack": s.slack.channel if s.slack else None,
        "email": s.email.channel if s.email else None, "email_recipients": len(s.email.recipients) if s.email else 0,
        "confidential_to_slack": s.confidential_to_slack, "confidential_to_email": s.confidential_to_email})
    await _store(request).put_settings(s)
    return s.model_dump()


@router.get("/flows/{flow_id}/runs/{run_id}/approval-requests")
async def approval_requests(flow_id: str, run_id: str, request: Request) -> Dict[str, Any]:
    run = await request.app.state.storage.runs.get(run_id)
    if run is None or (run.flow_id and run.flow_id != flow_id):
        raise HTTPException(status_code=404, detail="Run not found")
    msgs = await _store(request).messages_for(run_id)
    decided_via: dict[str, Any] = {}
    for e in await request.app.state.storage.events.list(run_id, after_seq=0):
        if e.type == "approval_decision":
            by = (e.data or {}).get("decided_by") or {}
            decided_via[str((e.data or {}).get("node_id"))] = by.get("via")
    return {"requests": [{"ref": m.id, "node_id": m.node_id, "version": m.version, "expires_ts": m.expires_ts,
                          "sent_to": m.sent_to, "decided": m.decided, "lookalike": m.lookalike} for m in msgs],
            "decided_via": decided_via}


# ---------------------------------------------------------------------------------------------- email page

class RefBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ref: str = Field(min_length=16, max_length=64)


class RefDecideBody(RefBody):
    decision: bool
    confirm_lookalike: bool = False


async def _ref_elsewhere(request: Request, ref_hash: str) -> Optional[str]:
    """6.5: the caller's OTHER active workspace holding this approval link (never one they are not a member of)."""
    from agentos.security.workspaces.context import bind_workspace, current_workspace_or_none

    p = _p(request)
    access = getattr(request.app.state, "access", None)
    if p is None or p.user_id is None or access is None:
        return None
    user = await access.get_user(p.user_id)
    here = current_workspace_or_none()
    for m in await access.memberships_of(p.user_id):
        ws = m["workspace_id"]
        if ws == here or user is None or await access.role_in(user, ws) is None:
            continue
        doc = await request.app.state.workspaces.registry.get(ws)
        if doc is None or doc.get("status", "active") != "active":
            continue
        with bind_workspace(ws):
            if await _store(request).get_ref(ref_hash) is not None:
                return ws
    return None


async def _ref(request: Request, raw: str) -> Any:
    r = await _store(request).get_ref(hash_ref(raw))
    if r is None:
        other = await _ref_elsewhere(request, hash_ref(raw))
        if other is not None:  # 6.5: switching is explicit; nothing is decided across workspaces
            raise HTTPException(status_code=409, headers=NO_REFERRER,
                                detail={"message": "This approval belongs to another of your workspaces: switch "
                                                   "to it, then open the link again", "workspace_id": other})
    if r is None or r.expires_ts < _now(request):
        # one message for unknown, used and expired: the reference alone tells an attacker nothing
        raise HTTPException(status_code=404, detail="This approval link is invalid, already used or expired",
                            headers=NO_REFERRER)
    return r


@router.post("/approvals/email/open")
async def email_open(body: RefBody, request: Request) -> JSONResponse:
    """Resolve the link for the logged-in approver (no decision, reference not consumed)."""
    r = await _ref(request, body.ref)
    return JSONResponse({"flow_id": r.flow_id, "run_id": r.run_id, "node_id": r.node_id, "version": r.version,
                         "expires_ts": r.expires_ts}, headers=NO_REFERRER)


@router.post("/approvals/email/decide")
async def email_decide(body: RefDecideBody, request: Request) -> JSONResponse:
    """Session + CSRF (middleware) + approve capability; the reference is consumed only by a decision."""
    from agentos_server.approvals.decide import Actor, decide

    p = _p(request)
    if p is None or p.kind != "session":
        raise HTTPException(status_code=400, detail="Deciding from an email link needs a browser login session",
                            headers=NO_REFERRER)
    r = await _ref(request, body.ref)
    actor = Actor(user_id=p.user_id, username=p.username or p.actor, role=p.role, via="email")
    result = await decide(request, actor=actor, flow_id=r.flow_id, run_id=r.run_id, node_id=r.node_id,
                          decision=body.decision, confirm_lookalike=body.confirm_lookalike, channel="email",
                          version=r.version)
    await _store(request).consume_ref(r.id)  # single use (on_decided also closes every ref of this request)
    return JSONResponse(result, headers=NO_REFERRER)
