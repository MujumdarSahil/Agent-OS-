"""5.1 OAuth connections API (docs/evidence/5.1.md D2, D3, D11, D12).

- GET  /api/v2/oauth/providers                     read   provider list, purposes, scopes, the fixed redirect URI
- GET  /api/v2/oauth/apps                          read   provider apps (client_secret_set only, never the secret)
- POST /api/v2/oauth/apps                          admin  register a provider app (client secret -> vault)
- PUT  /api/v2/oauth/apps/{app_id}                 admin
- DELETE /api/v2/oauth/apps/{app_id}               admin
- GET  /api/v2/oauth/connections                   build  own + shared connections (admin: all)
- POST /api/v2/oauth/connections/start             build  -> {authorize_url, connection_id}; sets the HttpOnly
                                                          binding cookie for the callback
- POST /api/v2/oauth/connections/{id}/reauthorize  build  owner or admin
- POST /api/v2/oauth/connections/{id}/disconnect   build  owner or admin; revokes at the provider, deletes tokens
- PUT  /api/v2/oauth/connections/{id}/sharing      admin
- GET  /api/v2/oauth/callback                      public state-authenticated; redirects to the UI with a result code

Every user action is audited BEFORE it applies (503 and nothing changes if the audit entry cannot be written);
details are metadata only. No response, redirect URL, log line or audit detail carries a token, code, verifier or
client secret.
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import ValidationError

from agentos.integrations.oauth.http import OAuthHTTPError
from agentos.integrations.oauth.models import OAuthApp
from agentos.integrations.oauth.providers import GITHUB, GOOGLE, SLACK, ProviderConfigError
from agentos.integrations.oauth.service import OAuthError
from agentos_server.audit_support import audit, audit_best_effort

router = APIRouter(tags=["v2-oauth"])

BIND_COOKIE = "agentos_oauth_bind"
CALLBACK_PATH = "/api/v2/oauth/callback"


def _svc(request: Request) -> Any:
    svc = getattr(request.app.state, "oauth", None)
    if svc is None:
        raise HTTPException(status_code=503, detail="OAuth connections are not configured")
    return svc


def _principal(request: Request) -> Any:
    return getattr(request.state, "principal", None)


def _who(request: Request) -> tuple[Optional[str], Optional[str]]:
    """(username, role); the legacy local token acts as its audit actor name with the admin role."""
    p = _principal(request)
    if p is None:
        return None, None
    return (p.username if p.kind != "legacy" else p.actor), p.role


def _err(e: Exception) -> HTTPException:
    if isinstance(e, OAuthError):
        return HTTPException(status_code=e.status, detail=str(e))
    if isinstance(e, (ProviderConfigError, OAuthHTTPError)):
        return HTTPException(status_code=400, detail=str(e))
    return HTTPException(status_code=400, detail="invalid request")


@router.get("/oauth/providers")
async def providers(request: Request) -> Dict[str, Any]:
    svc = _svc(request)

    def desc(p: Any) -> Dict[str, Any]:
        return {"name": p.name, "title": p.title,
                "purposes": {k: {"request": list(v.request), "required": list(v.required)}
                             for k, v in p.purposes.items()}}

    return {"redirect_uri": svc.redirect_uri,
            "providers": [desc(GOOGLE), desc(SLACK), desc(GITHUB),
                          {"name": "microsoft", "title": "Microsoft 365 (Outlook)", "needs_tenant": True,
                           "purposes": {"send": {"required": ["Mail.Send"]}, "read": {"required": ["Mail.Read"]},
                                        "send+read": {"required": ["Mail.Send", "Mail.Read"]}}},
                          {"name": "generic", "title": "Generic OAuth2 (http_request only)",
                           "purposes": {"api": {}}}]}


# ------------------------------------------------------------------ provider apps (admin)

def _parse_app(payload: Dict[str, Any], app_id: Optional[str], created_by: str) -> tuple[OAuthApp, Optional[str]]:
    body = {k: v for k, v in payload.items() if k not in ("client_secret", "client_secret_set", "client_secret_ref",
                                                          "created_at", "created_by")}
    if app_id is not None:
        body["id"] = app_id
    secret = payload.get("client_secret")
    if secret is not None and (not isinstance(secret, str) or not secret or len(secret) > 2000):
        raise HTTPException(status_code=400, detail="client_secret must be non-empty text")
    try:
        app = OAuthApp.model_validate({**body, "created_by": created_by})
    except ValidationError as e:
        err = e.errors()[0]
        loc = ".".join(str(x) for x in err.get("loc", ()) if not isinstance(x, int))
        raise HTTPException(status_code=400, detail=f"Invalid provider app ({loc or 'body'}): {err['msg']}") from None
    return app, secret


def _app_meta(app: OAuthApp, secret_changed: bool) -> Dict[str, Any]:
    return {"provider": app.provider, "client_id": app.client_id, "tenant": app.tenant,
            "github_scope": app.github_scope if app.provider == "github" else None,
            "custom": bool(app.custom), "secret_changed": secret_changed}


@router.get("/oauth/apps")
async def list_apps(request: Request) -> Dict[str, Any]:
    return {"apps": [a.public() for a in await _svc(request).store.list_apps()]}


@router.post("/oauth/apps", status_code=201)
async def create_app(payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    svc = _svc(request)
    app, secret = _parse_app(payload, None, _who(request)[0] or "")
    if await svc.store.get_app(app.id) is not None:
        raise HTTPException(status_code=409, detail=f"Provider app {app.id!r} already exists")
    await audit(request, "oauth.app.create", "oauth_app", app.id, details=_app_meta(app, secret is not None))
    try:
        saved = await svc.save_app(app, secret, create=True)
    except Exception as e:
        raise _err(e) from None
    return saved.public()


@router.put("/oauth/apps/{app_id}")
async def update_app(app_id: str, payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    svc = _svc(request)
    if await svc.store.get_app(app_id) is None:
        raise HTTPException(status_code=404, detail="Provider app not found")
    app, secret = _parse_app(payload, app_id, _who(request)[0] or "")
    await audit(request, "oauth.app.update", "oauth_app", app_id, details=_app_meta(app, secret is not None))
    try:
        saved = await svc.save_app(app, secret, create=False)
    except Exception as e:
        raise _err(e) from None
    return saved.public()


@router.delete("/oauth/apps/{app_id}")
async def delete_app(app_id: str, request: Request) -> Dict[str, Any]:
    svc = _svc(request)
    if await svc.store.get_app(app_id) is None:
        raise HTTPException(status_code=404, detail="Provider app not found")
    await audit(request, "oauth.app.delete", "oauth_app", app_id)
    try:
        await svc.delete_app(app_id)
    except Exception as e:
        raise _err(e) from None
    return {"deleted": app_id}


# ------------------------------------------------------------------ connections

@router.get("/oauth/connections")
async def list_connections(request: Request) -> Dict[str, Any]:
    username, role = _who(request)
    conns = await _svc(request).store.list_connections()
    return {"connections": [c.public() for c in conns if c.can_use(username, role)]}


async def _start(request: Request, payload: Dict[str, Any], reauthorize: Optional[str]) -> JSONResponse:
    svc = _svc(request)
    p = _principal(request)
    username, role = _who(request)
    if reauthorize:
        conn = await svc.store.get_connection(reauthorize)
        if conn is None or not conn.can_use(username, role):
            raise HTTPException(status_code=404, detail="Connection not found")
        app_id, purpose, name, conf = conn.app_id, conn.purpose, conn.name, conn.confidentiality
    else:
        app_id = payload.get("app_id")
        purpose = payload.get("purpose")
        name = payload.get("name") or ""
        conf = payload.get("confidentiality") or "confidential"
        if not isinstance(app_id, str) or not isinstance(purpose, str) or not isinstance(name, str) or \
                not (1 <= len(name.strip()) <= 80) or conf not in ("public", "internal", "confidential", "secret"):
            raise HTTPException(status_code=400, detail="app_id, purpose, name (1-80 chars) and a valid "
                                                        "confidentiality are required")
    action = "oauth.connect.reauthorize" if reauthorize else "oauth.connect.start"
    await audit(request, action, "oauth_connection", reauthorize or "new",
                details={"app_id": app_id, "purpose": purpose, "confidentiality": conf})
    try:
        url, binding, conn_id = await svc.start(
            app_id, purpose, name.strip(), username=username, role=role, actor=p.actor if p else "anonymous",
            session_hash=getattr(p, "session_hash", None), confidentiality=conf, reauthorize=reauthorize)
    except Exception as e:
        raise _err(e) from None
    resp = JSONResponse({"authorize_url": url, "connection_id": conn_id, "expires_in": 600})
    resp.set_cookie(BIND_COOKIE, binding, max_age=600, path=CALLBACK_PATH, httponly=True, samesite="lax",
                    secure=svc.redirect_uri.startswith("https://"))
    return resp


@router.post("/oauth/connections/start")
async def start_connection(payload: Dict[str, Any], request: Request) -> JSONResponse:
    return await _start(request, payload, None)


@router.post("/oauth/connections/{conn_id}/reauthorize")
async def reauthorize_connection(conn_id: str, request: Request) -> JSONResponse:
    return await _start(request, {}, conn_id)


@router.post("/oauth/connections/{conn_id}/disconnect")
async def disconnect_connection(conn_id: str, request: Request) -> Dict[str, Any]:
    svc = _svc(request)
    username, role = _who(request)
    conn = await svc.store.get_connection(conn_id)
    if conn is None or not conn.can_use(username, role):
        raise HTTPException(status_code=404, detail="Connection not found")
    if role != "admin" and conn.created_by != username:
        raise HTTPException(status_code=403, detail="Only the owner or an admin can disconnect this connection")
    await audit(request, "oauth.disconnect", "oauth_connection", conn_id,
                details={"provider": conn.provider, "name": conn.name})
    try:
        res = await svc.disconnect(conn_id)
    except Exception as e:
        raise _err(e) from None
    return {"connection_id": conn_id, **res}


@router.put("/oauth/connections/{conn_id}/sharing")
async def share_connection(conn_id: str, payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    svc = _svc(request)
    users = payload.get("users")
    if not isinstance(users, list) or len(users) > 100 or not all(isinstance(u, str) and len(u) <= 100 for u in users):
        raise HTTPException(status_code=400, detail="users must be a list of usernames")
    if await svc.store.get_connection(conn_id) is None:
        raise HTTPException(status_code=404, detail="Connection not found")
    await audit(request, "oauth.share", "oauth_connection", conn_id, details={"users": len(users)})
    conn = await svc.share(conn_id, users)
    return conn.public()


# ------------------------------------------------------------------ callback (public, state-authenticated)

def _ui_redirect(request: Request, result: str) -> RedirectResponse:
    notify = getattr(request.app.state, "notify", None)
    base = (getattr(notify, "ui_base_url", None) or "").rstrip("/")
    resp = RedirectResponse(f"{base}/settings/connections?oauth={result}", status_code=303)
    resp.delete_cookie(BIND_COOKIE, path=CALLBACK_PATH)
    return resp


async def _link_identity(request: Request, ident: Any) -> RedirectResponse:
    import time as _t

    from agentos_server.routes_v2.approvals import add_link

    notify = getattr(request.app.state, "notify", None)
    base = (getattr(notify, "ui_base_url", None) or "").rstrip("/")
    user = await request.app.state.access.find_user(ident.username) if ident.username else None
    result = "linked"
    if user is None:
        result = "unknown_user"
    else:
        try:
            await add_link(request.app, user_id=user["id"], team_id=ident.team_id, slack_user_id=ident.user_id,
                           method="oidc", actor=user["username"], now=_t.time())
        except HTTPException as e:
            result = "already_linked" if e.status_code == 409 else "invalid"
    resp = RedirectResponse(f"{base}/settings/integrations?slack_link={result}", status_code=303)
    resp.delete_cookie(BIND_COOKIE, path=CALLBACK_PATH)
    return resp


@router.get("/oauth/callback")
async def oauth_callback(request: Request) -> RedirectResponse:
    """Query: state, code | error. Any other parameter (redirect_uri included) is ignored."""
    from agentos_server.access_mw import session_cookie

    svc = _svc(request)
    q = request.query_params
    raw_session = session_cookie({k.lower(): v for k, v in request.headers.items()})
    session_hash = hashlib.sha256(raw_session.encode("utf-8")).hexdigest() if raw_session else None
    from agentos.integrations.oauth.service import IdentityResult

    try:
        conn = await svc.callback(state=q.get("state"), code=q.get("code"), error=q.get("error"),
                                  binding_cookie=request.cookies.get(BIND_COOKIE), session_hash=session_hash)
        if isinstance(conn, IdentityResult):  # 5.2: Sign in with Slack -> link the AgentOS user (no token kept)
            return await _link_identity(request, conn)
    except OAuthError as e:
        await audit_best_effort(request.app, "oauth.connect.refused", "oauth_connection", "unknown",
                                outcome="refused", details={"reason": e.code})
        return _ui_redirect(request, e.code)
    except (OAuthHTTPError, ProviderConfigError):
        await audit_best_effort(request.app, "oauth.connect.refused", "oauth_connection", "unknown",
                                outcome="refused", details={"reason": "provider_unreachable"})
        return _ui_redirect(request, "provider_unreachable")
    await audit_best_effort(request.app, "oauth.connect.complete", "oauth_connection", conn.id,
                            details={"provider": conn.provider, "status": conn.status,
                                     "granted_scopes": conn.granted_scopes, "purpose": conn.purpose},
                            actor=conn.created_by or "unknown", source="ui")
    return _ui_redirect(request, "connected" if conn.status == "active" else conn.status)
