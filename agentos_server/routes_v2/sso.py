"""6.4 SSO routes: admin configuration and the OIDC browser flow. Design and threats: docs/evidence/6.4.md.

- GET  /api/v2/sso/config                admin   config (no secrets; ``has_client_secret`` only)
- PUT  /api/v2/sso/config                admin   validated patch; audited (break-glass on/off audited on its own)
- PUT  /api/v2/sso/oidc/client-secret    admin   write-only, into the vault; refused for API tokens
- GET  /api/v2/auth/sso/oidc/start       public  302 to the IdP; sets the short-lived browser binding cookie
- GET  /api/v2/auth/sso/oidc/callback    public  code -> verified ID token -> user -> NEW session (T-42)
- GET  /api/v2/auth/sso/saml/start       public  302 to the IdP with an AuthnRequest; sets the SAML binding cookie
- POST /api/v2/auth/sso/saml/acs         saml_signed  signed SAML response -> user -> NEW session (T-50..T-54)
- GET  /api/v2/sso/scim/tokens           admin   SCIM tokens (metadata only, never the token or its hash)
- POST /api/v2/sso/scim/tokens           admin   new SCIM token, shown ONCE; refused for API tokens (T-55)
- DELETE /api/v2/sso/scim/tokens/{id}    admin   revoke

The callback answers with a tiny same-origin page that navigates to "/" instead of a 302: a SameSite=Strict session
cookie set inside a redirect chain that started on the IdP's site is not sent on the next hop, so a page-initiated
navigation is needed. The target is fixed (no ``return_to`` from the request: T-40).
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel

from agentos.security.access.sso.config import SSOConfigError, public_config
from agentos_server.audit_support import audit, audit_best_effort, source_of

router = APIRouter(tags=["v2-sso"])

BIND_COOKIE = "agentos_sso_bind"
BIND_PATH = "/api/v2/auth/sso"
# SAML: the IdP POSTs the response cross-site, so a SameSite=Lax cookie would not be sent. This one cookie is
# SameSite=None; Secure, HttpOnly, scoped to the ACS path only, 10 minutes, and holds only a random binding value.
SAML_BIND_COOKIE = "agentos_saml_bind"
SAML_ACS_ROUTE = "/api/v2/auth/sso/saml/acs"
MAX_SAML_FORM = 400_000
# Reasons a user may see (they can act on them); everything else is "sso_failed".
USER_REASONS = {"no_account", "no_role_mapping", "user_disabled", "email_not_verified", "oidc_disabled",
                "saml_disabled", "break_glass_account"}
CONFIG_KEYS = ("oidc", "saml", "role_rules", "default_role", "jit_create", "link_by_email", "break_glass_enabled")


class ClientSecretBody(BaseModel):
    client_secret: str


def _rt(request: Request) -> Any:
    rt = getattr(request.app.state, "sso", None)
    if rt is None:
        raise HTTPException(status_code=503, detail="SSO is not available on this server")
    return rt


def _secure(request: Request) -> bool:
    from agentos.core.server_mode import load_host_policy

    if load_host_policy().https:  # 6.6-pre: server mode with an https public URL
        return True
    scheme = getattr(request.state, "scheme", None)
    return (scheme or request.url.scheme) == "https"


# ------------------------------------------------------------------ admin config


@router.get("/sso/config")
async def get_sso_config(request: Request) -> dict[str, Any]:
    rt = _rt(request)
    out = public_config(await rt.config())
    out["redirect_uri"] = rt.redirect_uri
    out["saml_acs_url"] = getattr(rt, "saml_acs_url", None)
    return out


@router.put("/sso/config")
async def put_sso_config(body: dict[str, Any], request: Request) -> dict[str, Any]:
    rt = _rt(request)
    before = await rt.config()
    try:
        new = await rt.preview_config(body)
    except SSOConfigError as e:
        raise HTTPException(status_code=400, detail=str(e))
    changed = sorted(k for k in CONFIG_KEYS if before.get(k) != new.get(k))
    if before.get("break_glass_enabled") != new.get("break_glass_enabled"):
        await audit(request, "sso.break_glass_enable" if new["break_glass_enabled"] else "sso.break_glass_disable",
                    "sso", "break_glass")
    await audit(request, "sso.config_update", "sso", "config",
                details={"changed": changed, "oidc_enabled": bool(new["oidc"]["enabled"]),
                         "saml_enabled": bool(new["saml"]["enabled"]), "rules": len(new["role_rules"]),
                         "default_role": new["default_role"], "jit_create": new["jit_create"],
                         "link_by_email": new["link_by_email"]})
    p = getattr(request.state, "principal", None)
    await rt.save_config(new, p.actor if p else "unknown")
    return await get_sso_config(request)


@router.put("/sso/oidc/client-secret")
async def put_client_secret(body: ClientSecretBody, request: Request) -> dict[str, Any]:
    p = getattr(request.state, "principal", None)
    if p is not None and p.kind == "pat":
        raise HTTPException(status_code=403, detail="Set the client secret from the web UI (not with an API token)")
    secret = body.client_secret
    if not (1 <= len(secret) <= 4096) or any(ord(c) < 32 for c in secret):
        raise HTTPException(status_code=400, detail="client_secret must be 1-4096 printable characters")
    await audit(request, "sso.client_secret_set", "sso", "oidc")
    await _rt(request).set_client_secret(secret)
    return {"ok": True, "has_client_secret": True}


# ------------------------------------------------------------------ OIDC browser flow


def error_redirect(reason: str) -> RedirectResponse:
    code = reason if reason in USER_REASONS else "sso_failed"
    resp = RedirectResponse(f"/?sso_error={code}", status_code=303)
    resp.delete_cookie(BIND_COOKIE, path=BIND_PATH)
    resp.delete_cookie(SAML_BIND_COOKIE, path=SAML_ACS_ROUTE, secure=True, samesite="none")
    return resp


async def _audit_failed(request: Request, provider: str, reason: str, step: str = "callback") -> None:
    await audit_best_effort(request.app, "auth.sso_login", "sso", provider, outcome="failed",
                            details={"provider": provider, "step": step, "reason": reason}, actor="anonymous",
                            source=source_of(request))


@router.get("/auth/sso/oidc/start")
async def oidc_start(request: Request) -> Any:
    from agentos.security.access.sso.oidc import SSOError, SSOUnavailable

    rt = _rt(request)
    try:
        client = await rt.oidc_client()
        url, binding = await client.start()
    except SSOUnavailable as e:
        raise HTTPException(status_code=501, detail=str(e))
    except SSOError as e:
        await _audit_failed(request, "oidc", e.reason, "start")
        return error_redirect(e.reason)
    except Exception:
        await _audit_failed(request, "oidc", "idp_unreachable", "start")
        return error_redirect("idp_unreachable")
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie(BIND_COOKIE, binding, max_age=600, path=BIND_PATH, httponly=True, samesite="lax",
                    secure=_secure(request))
    return resp


def landing_page() -> HTMLResponse:
    body = ("<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='refresh' content='0;url=/'>"
            "<title>Signing in</title></head><body><p>Signed in. <a href='/'>Continue to AgentOS</a></p></body></html>")
    return HTMLResponse(body, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


@router.get("/auth/sso/oidc/callback")
async def oidc_callback(request: Request, code: Optional[str] = None, state: Optional[str] = None,
                        error: Optional[str] = None) -> Any:
    from agentos.security.access.sso.oidc import SSOError, SSOUnavailable

    rt = _rt(request)
    binding = request.cookies.get(BIND_COOKIE)
    try:
        if error:
            raise SSOError("idp_error")
        client = await rt.oidc_client()
        ident = await client.finish(state, code, binding)
        cfg = await rt.config()
        result = await rt.accounts.login(
            cfg, "oidc", ident.issuer, ident.subject, email=ident.email, email_verified=ident.email_verified,
            groups=ident.groups, display_name=ident.name, preferred_username=ident.preferred_username)
    except SSOUnavailable as e:
        raise HTTPException(status_code=501, detail=str(e))
    except SSOError as e:
        await _audit_failed(request, "oidc", e.reason)
        return error_redirect(e.reason)
    except Exception:
        await _audit_failed(request, "oidc", "idp_unreachable")
        return error_redirect("idp_unreachable")
    return await finish_sso_login(request, result, "oidc")


async def finish_sso_login(request: Request, result: Any, provider: str) -> HTMLResponse:
    """Shared by OIDC and SAML: audit what changed, then a NEW session (fixation-safe) and the landing page."""
    from agentos_server.routes_v2.access import issue_session

    user = result.user
    actor = user["username"]
    if result.created:
        await audit_best_effort(request.app, "user.create", "user", user["id"], actor=actor,
                                details={"role": user["role"], "via": f"sso_{provider}"}, source=source_of(request))
    elif result.role_before is not None and result.role_before != result.role_after:
        await audit_best_effort(request.app, "user.role_change", "user", user["id"], actor=actor,
                                details={"from": result.role_before, "to": result.role_after,
                                         "via": f"sso_{provider}"}, source=source_of(request))
    await audit(request, "auth.sso_login", "user", user["id"], actor=actor,
                details={"provider": provider, "username": user["username"], "linked_by_email": result.linked})
    resp = landing_page()
    await issue_session(request, resp, user)
    resp.delete_cookie(BIND_COOKIE, path=BIND_PATH)
    resp.delete_cookie(SAML_BIND_COOKIE, path=SAML_ACS_ROUTE, secure=True, samesite="none")
    return resp


# ------------------------------------------------------------------ SAML browser flow


@router.get("/auth/sso/saml/start")
async def saml_start(request: Request) -> Any:
    from agentos.security.access.sso.oidc import SSOError, SSOUnavailable

    rt = _rt(request)
    try:
        client = await rt.saml_client()
        url, binding = await client.start()
    except SSOUnavailable as e:
        raise HTTPException(status_code=501, detail=str(e))
    except SSOError as e:
        await _audit_failed(request, "saml", e.reason, "start")
        return error_redirect(e.reason)
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie(SAML_BIND_COOKIE, binding, max_age=600, path=SAML_ACS_ROUTE, httponly=True, samesite="none",
                    secure=True)
    return resp


@router.post("/auth/sso/saml/acs")
async def saml_acs(request: Request) -> Any:
    """Capability saml_signed: no AgentOS login here; the signed response, the pending request and the browser
    binding cookie are the only things that count. A session cookie or API token sent along grants nothing."""
    from urllib.parse import parse_qs

    from agentos.security.access.sso.oidc import SSOError, SSOUnavailable

    rt = _rt(request)
    binding = request.cookies.get(SAML_BIND_COOKIE)
    try:
        ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
        raw = await request.body()
        if ctype != "application/x-www-form-urlencoded" or len(raw) > MAX_SAML_FORM:
            raise SSOError("saml_response_missing")
        form = parse_qs(raw.decode("ascii", errors="replace"), max_num_fields=10)
        values = form.get("SAMLResponse") or []
        if len(values) != 1:
            raise SSOError("saml_response_missing")
        client = await rt.saml_client()
        ident = await client.finish(values[0], binding)
        cfg = await rt.config()
        # SAML carries no "email verified" flag: the email is NOT used to link to an existing account (design note
        # in docs/evidence/6.4.md); SCIM-provisioned users are matched by their SCIM userName.
        result = await rt.accounts.login(
            cfg, "saml", ident.issuer, ident.subject, email=ident.email, email_verified=False,
            groups=ident.groups, display_name=ident.name, preferred_username=ident.subject)
    except SSOUnavailable as e:
        raise HTTPException(status_code=501, detail=str(e))
    except SSOError as e:
        await _audit_failed(request, "saml", e.reason, "acs")
        return error_redirect(e.reason)
    return await finish_sso_login(request, result, "saml")


# ------------------------------------------------------------------ SCIM tokens (admin)


@router.get("/sso/scim/tokens")
async def list_scim_tokens(request: Request) -> dict[str, Any]:
    rt = _rt(request)
    return {"tokens": [rt.scim_tokens.public(d) for d in await rt.scim_tokens.list()],
            "scim_base_url": rt.saml_acs_url.split("/api/v2/", 1)[0] + "/api/v2/scim/v2"}


@router.post("/sso/scim/tokens")
async def create_scim_token(body: dict[str, Any], request: Request) -> dict[str, Any]:
    from agentos.security.access.sso.scim import SCIMError

    p = getattr(request.state, "principal", None)
    if p is not None and p.kind == "pat":
        raise HTTPException(status_code=403, detail="Create SCIM tokens from the web UI (not with an API token)")
    rt = _rt(request)
    name = body.get("name") if isinstance(body, dict) else None
    if not isinstance(name, str) or not name.strip() or len(name) > 64:
        raise HTTPException(status_code=400, detail="name must be 1-64 characters")
    await audit(request, "sso.scim_token_create", "scim_token", name.strip())
    try:
        raw, doc = await rt.scim_tokens.create(name, p.actor if p else "unknown")
    except SCIMError as e:
        raise HTTPException(status_code=e.status, detail=e.detail)
    # The token is in this response only; it is never stored, logged or shown again.
    return {**rt.scim_tokens.public(doc), "token": raw}


@router.delete("/sso/scim/tokens/{token_id}")
async def revoke_scim_token(token_id: str, request: Request) -> dict[str, Any]:
    rt = _rt(request)
    doc = await rt.scim_tokens.docs.get(token_id)
    if doc is None:
        raise HTTPException(status_code=404, detail="SCIM token not found")
    await audit(request, "sso.scim_token_revoke", "scim_token", token_id, details={"name": doc["name"]})
    return rt.scim_tokens.public(await rt.scim_tokens.revoke(token_id))
