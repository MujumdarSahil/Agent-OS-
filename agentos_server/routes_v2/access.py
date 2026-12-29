"""3.4 access routes: setup, login/logout, me, own password and API tokens, users (admin), legacy token (admin).

Permissions are declared in agentos_server/permissions_table.py and enforced by SecurityMiddleware; handlers only
add the checks that depend on WHO is calling (a browser session vs an API token vs the legacy token).
Audited actions validate first, then write the audit entry (503 = not applied), then apply (3.1 rule).
Design: docs/evidence/3.4.md.
"""

from __future__ import annotations

import asyncio
import secrets
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict

from agentos.security.access import passwords as pw
from agentos.security.access.permissions import ROLE_DESCRIPTIONS, ROLES
from agentos.security.access.mfa import MFAError, MFALocked
from agentos.security.access.service import (
    MAX_PENDING_SIGNUPS, SESSION_ABSOLUTE_S, TOKEN_DEFAULT_DAYS, AccessError, AccessService, PendingApproval,
    Principal, sha256_hex,
)
from agentos.security.access.sso.config import default_config, sso_enabled
from agentos_server.access_mw import SESSION_COOKIE, session_cookie
from agentos_server.audit_support import audit, audit_best_effort, source_of

router = APIRouter(tags=["v2-access"])

GENERIC_LOGIN_ERROR = "Invalid username or password"


class SetupBody(BaseModel):
    username: str
    display_name: Optional[str] = None
    password: str


class LoginBody(BaseModel):
    username: str
    password: str


class SignupBody(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    username: str
    display_name: Optional[str] = None
    password: str


class ApproveBody(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    role: str


class AccessPolicyBody(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    allow_signup: Optional[bool] = None
    require_admin_mfa: Optional[bool] = None


class PasswordChangeBody(BaseModel):
    current_password: str
    new_password: str


class PasswordResetBody(BaseModel):
    new_password: str


class TokenBody(BaseModel):
    name: str
    expires_in_days: int = TOKEN_DEFAULT_DAYS


class UserCreateBody(BaseModel):
    username: str
    display_name: Optional[str] = None
    role: str
    password: str


class UserUpdateBody(BaseModel):
    display_name: Optional[str] = None
    role: Optional[str] = None
    disabled: Optional[bool] = None
    email: Optional[str] = None  # 5.2: approval email recipient ("" clears)
    groups: Optional[list[str]] = None  # 6.1: two-person approval "from different groups" ([] clears)
    break_glass: Optional[bool] = None  # 6.4: may use a password while SSO is on (MFA always)


class LegacyTokenBody(BaseModel):
    enabled: bool


class MfaTokenBody(BaseModel):
    mfa_token: str


class MfaTokenCodeBody(BaseModel):
    mfa_token: str
    code: str


class MfaCodeBody(BaseModel):
    code: str


# ------------------------------------------------------------------ helpers


def _svc(request: Request) -> AccessService:
    return request.app.state.access


def _principal(request: Request) -> Optional[Principal]:
    return getattr(request.state, "principal", None)


def _user_principal(request: Request, *, session_only: bool = False, why: str = "") -> Principal:
    p = _principal(request)
    if p is None or p.user_id is None:
        raise HTTPException(status_code=400, detail="This needs a user account (the legacy local token has none)")
    if session_only and p.kind != "session":
        raise HTTPException(status_code=403, detail=why or "Only possible from a logged-in browser session")
    return p


def _refuse_pat(request: Request, why: str) -> None:
    """5.7a F03: a personal access token cannot create users or set passwords. Either would let a leaked admin PAT
    become a password login (reset its own user's password, or create an admin with a known one), escaping the
    session-only rules for tokens and passwords. The web UI (session) and the legacy local token are unaffected."""
    p = _principal(request)
    if p is not None and p.kind == "pat":
        raise HTTPException(status_code=403, detail=why)


def _err(e: AccessError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=str(e))


def _client_ip(request: Request) -> str:
    """Return the resolved client IP (real client, respecting trusted proxies).

    Part 0 / 3.6b: SecurityMiddleware resolves the IP early and stores it in request.state.client_ip;
    we fall back to the direct peer address for requests that bypass middleware (e.g. tests that use
    the FastAPI TestClient directly against a bare app).
    """
    resolved = getattr(request.state, "client_ip", None)
    if resolved:
        return resolved
    return request.client.host if request.client else "unknown"


def _is_secure(request: Request) -> bool:
    from agentos.cli.server_mode import load_host_policy

    if load_host_policy().https:  # 6.6-pre: server mode with an https public URL: the session cookie is always Secure
        return True
    scheme = getattr(request.state, "scheme", None)
    if scheme:
        return scheme == "https"
    return request.url.scheme == "https"


def _set_session_cookie(response: Response, request: Request, raw: str) -> None:
    response.set_cookie(SESSION_COOKIE, raw, max_age=SESSION_ABSOLUTE_S, path="/", httponly=True,
                        samesite="strict", secure=_is_secure(request))


def _clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict",
                           secure=_is_secure(request))


def _me(request: Request, p: Principal) -> dict[str, Any]:
    out = p.public()
    out["csrf_token"] = _svc(request).csrf_token(p.session_hash) if p.session_hash else None
    out["separation_of_duties"] = bool(getattr(request.app.state, "separation_of_duties", False))
    return out


async def issue_session(request: Request, response: Response, user: dict[str, Any]) -> str:
    """6.4 (T-42): every successful login revokes the session presented with the request and issues a new id."""
    svc = _svc(request)
    old = session_cookie({k.lower(): v for k, v in request.headers.items()})
    if old and len(old) <= 128:
        await svc.revoke_session(sha256_hex(old))
    raw = await svc.create_session(user, _client_ip(request), request.headers.get("user-agent", ""))
    _set_session_cookie(response, request, raw)
    return raw


async def _login_response(request: Request, response: Response, user: dict[str, Any]) -> dict[str, Any]:
    svc = _svc(request)
    raw = await issue_session(request, response, user)
    p = await svc.resolve_session(raw)
    return {"user": svc.public_user(user), "me": _me(request, p)}


async def _sso_config(request: Request) -> dict[str, Any]:
    rt = getattr(request.app.state, "sso", None)
    return await rt.config() if rt is not None else default_config()


def _mfa(request: Request) -> Any:
    return request.app.state.mfa


def mfa_required_for(user: dict[str, Any], cfg: dict[str, Any], policy: Optional[dict[str, Any]] = None) -> bool:
    """6.4 D3: MFA is mandatory for break-glass accounts. Admins while SSO is off (6.4 D2): only when the access policy
    asks for it (owner decision 2026-12-29: off by default until 2.0 final; ``AGENTOS_REQUIRE_ADMIN_MFA=1`` forces it).
    Anyone can still turn MFA on for their own account."""
    if user.get("break_glass"):
        return True
    return user.get("role") == "admin" and not sso_enabled(cfg) and bool((policy or {}).get("require_admin_mfa"))


def _password_login_allowed(user: dict[str, Any], cfg: dict[str, Any]) -> bool:
    """6.4 D3: with SSO on, only break-glass accounts (while break-glass is enabled) may use a password."""
    return not sso_enabled(cfg) or (bool(user.get("break_glass")) and bool(cfg.get("break_glass_enabled", True)))


# ------------------------------------------------------------------ setup, login, logout, me


@router.get("/auth/status")
async def auth_status(request: Request) -> dict[str, Any]:
    from agentos.__version__ import __version__

    cfg = await _sso_config(request)
    sso = {"oidc": bool(cfg["oidc"].get("enabled")), "saml": bool(cfg["saml"].get("enabled")),
           "oidc_label": cfg["oidc"].get("display_name") or "Single sign-on",
           "saml_label": cfg["saml"].get("display_name") or "SAML single sign-on",
           "password_login": "break_glass" if sso_enabled(cfg) else "all"}
    svc = _svc(request)
    count = await svc.user_count()
    policy = await svc.access_policy()
    return {"setup_required": count == 0, "version": __version__,
            "roles": {r: ROLE_DESCRIPTIONS[r] for r in ROLES}, "sso": sso,
            "signup": bool(policy["allow_signup"]) and count > 0}


@router.post("/auth/setup")
async def auth_setup(body: SetupBody, request: Request, response: Response) -> dict[str, Any]:
    """First admin. Only while no user exists, and only with the local API token (nobody else on the network
    can claim admin)."""
    p = _principal(request)
    if p is None or p.kind != "legacy":
        raise HTTPException(status_code=401, detail="The local API token is required to create the first admin")
    svc = _svc(request)
    lock: asyncio.Lock = request.app.state.access_setup_lock
    async with lock:
        if await svc.user_count() > 0:
            raise HTTPException(status_code=409, detail="Setup is already done; log in instead")
        try:
            svc.validate_new_user(body.username, body.display_name, "admin", body.password)
        except AccessError as e:
            raise _err(e)
        await audit(request, "user.create", "user", body.username.strip().lower(),
                    details={"role": "admin", "via": "setup"}, actor=p.actor)
        try:
            created = await svc.create_user(body.username, body.display_name, "admin", body.password)
            await svc.ensure_super_admin()  # 6.5: the first setup admin is the instance super-admin
        except AccessError as e:
            await audit_best_effort(request.app, "user.create", "user", body.username.strip().lower(),
                                    outcome="failed", actor=p.actor, source=source_of(request))
            raise _err(e)
    return await _login_response(request, response, await svc.get_user(created["id"]))


@router.post("/auth/login")
async def auth_login(body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
    svc, limiter = _svc(request), request.app.state.login_limiter
    ip = _client_ip(request)
    wait = limiter.retry_after(ip, body.username)
    if wait > 0:
        secs = int(wait) + 1
        raise HTTPException(status_code=429, detail=f"Too many failed logins; try again in {secs} s",
                            headers={"Retry-After": str(secs)})
    try:
        user = await svc.check_login(body.username, body.password)
    except PendingApproval as e:
        raise _err(e)
    if user is None:
        limiter.failure(ip, body.username)
        agg = getattr(request.app.state, "auth_failures", None)
        if agg is not None:
            try:
                await agg.note(request.app, f"login-{source_of(request)}")  # per minute, no username (3.1 style)
            except Exception:
                pass
        raise HTTPException(status_code=401, detail=GENERIC_LOGIN_ERROR)
    cfg = await _sso_config(request)
    if not _password_login_allowed(user, cfg):  # 6.4 D3: same answer as a wrong password (no enumeration)
        await audit_best_effort(request.app, "auth.login", "user", user["id"], outcome="failed",
                                details={"username": user["username"], "reason": "sso_required"},
                                actor=user["username"], source=source_of(request))
        raise HTTPException(status_code=401, detail=GENERIC_LOGIN_ERROR)
    limiter.success(ip, body.username)
    mfa = _mfa(request)
    enrolled = await mfa.is_enrolled(user["id"])
    if enrolled or mfa_required_for(user, cfg, await svc.access_policy()):  # 6.4: password OK, 2nd factor next
        purpose = "verify" if enrolled else "enrol"
        token = await mfa.create_pending(user["id"], purpose)
        return {"mfa_required": True, "mfa_token": token, "enrol": purpose == "enrol"}
    await audit(request, "auth.login", "user", user["id"], details={"username": user["username"]},
                actor=user["username"])
    return await _login_response(request, response, user)


@router.post("/auth/signup", status_code=201)
async def auth_signup(body: SignupBody, request: Request) -> dict[str, Any]:
    """Self sign-up (owner decision 2026-12-29). Only when an admin has turned it on. The result is a *pending* account:
    disabled, no workspace membership, role chosen by the admin who approves it. No session is issued."""
    svc, limiter = _svc(request), request.app.state.signup_limiter
    ip = _client_ip(request)
    wait = limiter.retry_after(ip)
    if wait > 0:
        secs = int(wait) + 1
        raise HTTPException(status_code=429, detail=f"Too many sign-up requests; try again in {secs // 60 + 1} min",
                            headers={"Retry-After": str(secs)})
    limiter.hit(ip)
    if await svc.user_count() == 0:
        raise HTTPException(status_code=409, detail="Set up the first admin account first")
    if not (await svc.access_policy())["allow_signup"]:
        raise HTTPException(status_code=403, detail="Sign-up is turned off. Ask an admin for an account.")
    if await svc.pending_count() >= MAX_PENDING_SIGNUPS:
        raise HTTPException(status_code=429, detail="Too many sign-up requests are waiting; ask an admin")
    try:
        uname, _ = svc.validate_new_user(body.username, body.display_name, "viewer", body.password)
    except AccessError as e:
        raise _err(e)
    if await svc.find_user(uname) is not None:
        raise HTTPException(status_code=409, detail="This username is taken")
    await audit(request, "user.signup", "user", uname.lower(), details={"status": "pending"},
                actor=f"signup:{uname.lower()}")
    try:
        created = await svc.create_pending_user(body.username, body.display_name, body.password)
    except AccessError as e:
        await audit_best_effort(request.app, "user.signup", "user", uname.lower(), outcome="failed",
                                actor=f"signup:{uname.lower()}", source=source_of(request))
        raise _err(e)
    return {"status": "pending", "username": created["username"],
            "message": "Request sent. An admin must approve your account before you can sign in."}


# ------------------------------------------------------------------ 6.4 MFA during login (pending token, no session)


def _mfa_err(e: MFAError) -> HTTPException:
    return HTTPException(status_code=429 if isinstance(e, MFALocked) else 401, detail=str(e))


async def _pending_user(request: Request, d: dict[str, Any]) -> dict[str, Any]:
    """The user of a pending login, re-checked now (disabled, or SSO switched on meanwhile -> refused)."""
    user = await _svc(request).get_user(d["user_id"])
    if user is None or user.get("disabled") or not _password_login_allowed(user, await _sso_config(request)):
        await _mfa(request).consume_pending(d)
        raise HTTPException(status_code=401, detail="The sign-in step expired; log in again")
    return user


async def _complete_login(request: Request, response: Response, user: dict[str, Any], method: str) -> dict[str, Any]:
    cfg = await _sso_config(request)
    details = {"username": user["username"], "mfa": method}
    if user.get("break_glass") and sso_enabled(cfg):
        await audit(request, "auth.break_glass_login", "user", user["id"], details=details, actor=user["username"])
    await audit(request, "auth.login", "user", user["id"], details=details, actor=user["username"])
    return await _login_response(request, response, user)


@router.post("/auth/mfa/verify")
async def mfa_verify(body: MfaTokenCodeBody, request: Request, response: Response) -> dict[str, Any]:
    mfa = _mfa(request)
    try:
        d = await mfa.get_pending(body.mfa_token, "verify")
    except MFAError as e:
        raise _mfa_err(e)
    user = await _pending_user(request, d)
    try:
        method = await mfa.verify(user["id"], body.code)
    except MFAError as e:
        if not isinstance(e, MFALocked):
            await mfa.pending_failed(d)
        await audit_best_effort(request.app, "auth.mfa", "user", user["id"], outcome="failed",
                                details={"reason": "locked" if isinstance(e, MFALocked) else "wrong_code"},
                                actor=user["username"], source=source_of(request))
        raise _mfa_err(e)
    if not await mfa.consume_pending(d):
        raise HTTPException(status_code=401, detail="The sign-in step expired; log in again")
    return await _complete_login(request, response, user, method)


@router.post("/auth/mfa/enrol/start")
async def mfa_enrol_start(body: MfaTokenBody, request: Request) -> dict[str, Any]:
    mfa = _mfa(request)
    try:
        d = await mfa.get_pending(body.mfa_token, "enrol")
    except MFAError as e:
        raise _mfa_err(e)
    user = await _pending_user(request, d)
    try:
        return await mfa.begin_enrolment(user["id"], user["username"])
    except MFAError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/auth/mfa/enrol/confirm")
async def mfa_enrol_confirm(body: MfaTokenCodeBody, request: Request, response: Response) -> dict[str, Any]:
    mfa = _mfa(request)
    try:
        d = await mfa.get_pending(body.mfa_token, "enrol")
    except MFAError as e:
        raise _mfa_err(e)
    user = await _pending_user(request, d)
    try:
        codes = await mfa.confirm_enrolment(user["id"], body.code)
    except MFAError as e:
        await mfa.pending_failed(d)
        raise _mfa_err(e)
    if not await mfa.consume_pending(d):
        raise HTTPException(status_code=401, detail="The sign-in step expired; log in again")
    await audit_best_effort(request.app, "mfa.enrol", "user", user["id"], actor=user["username"],
                            details={"method": "totp", "via": "login"}, source=source_of(request))
    out = await _complete_login(request, response, user, "totp_enrol")
    return {**out, "recovery_codes": codes, "note": "Shown once. Store the recovery codes now."}


# ------------------------------------------------------------------ 6.4 MFA for the signed-in user (session only)


@router.get("/auth/mfa")
async def my_mfa(request: Request) -> dict[str, Any]:
    p = _user_principal(request)
    user = await _svc(request).get_user(p.user_id) or {}
    return {**await _mfa(request).status(p.user_id),
            "required": mfa_required_for(user, await _sso_config(request), await _svc(request).access_policy())}


@router.post("/auth/mfa/setup")
async def my_mfa_setup(request: Request) -> dict[str, Any]:
    p = _user_principal(request, session_only=True, why="Set up MFA from the web UI")
    try:
        return await _mfa(request).begin_enrolment(p.user_id, p.username or p.user_id)
    except MFAError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/auth/mfa/setup/confirm")
async def my_mfa_setup_confirm(body: MfaCodeBody, request: Request) -> dict[str, Any]:
    p = _user_principal(request, session_only=True, why="Set up MFA from the web UI")
    try:
        codes = await _mfa(request).confirm_enrolment(p.user_id, body.code)
    except MFAError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    await audit_best_effort(request.app, "mfa.enrol", "user", p.user_id, actor=p.actor,
                            details={"method": "totp", "via": "settings"}, source=source_of(request))
    return {"recovery_codes": codes, "note": "Shown once. Store the recovery codes now."}


@router.post("/auth/mfa/recovery-codes")
async def my_mfa_recovery_codes(body: MfaCodeBody, request: Request) -> dict[str, Any]:
    p = _user_principal(request, session_only=True, why="Manage MFA from the web UI")
    mfa = _mfa(request)
    try:
        await mfa.verify(p.user_id, body.code)
    except MFAError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    await audit(request, "mfa.recovery_codes_new", "user", p.user_id)
    return {"recovery_codes": await mfa.new_recovery_codes(p.user_id),
            "note": "Shown once. The previous recovery codes no longer work."}


@router.post("/auth/mfa/disable")
async def my_mfa_disable(body: MfaCodeBody, request: Request) -> dict[str, Any]:
    p = _user_principal(request, session_only=True, why="Manage MFA from the web UI")
    user = await _svc(request).get_user(p.user_id) or {}
    if mfa_required_for(user, await _sso_config(request), await _svc(request).access_policy()):
        raise HTTPException(status_code=409, detail="MFA is required for your account and cannot be turned off")
    mfa = _mfa(request)
    try:
        await mfa.verify(p.user_id, body.code)
    except MFAError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    await audit(request, "mfa.disable", "user", p.user_id)
    await mfa.disable(p.user_id)
    return {"ok": True}


@router.post("/auth/logout")
async def auth_logout(request: Request, response: Response) -> dict[str, bool]:
    p = _user_principal(request, session_only=True, why="Logout ends a browser session; revoke API tokens instead")
    await audit(request, "auth.logout", "user", p.user_id)
    await _svc(request).revoke_session(p.session_hash)
    _clear_session_cookie(response, request)
    return {"ok": True}


@router.get("/auth/me")
async def auth_me(request: Request) -> dict[str, Any]:
    p = _principal(request)
    if p is None:
        raise HTTPException(status_code=401, detail="Not logged in")
    return _me(request, p)


@router.post("/auth/password")
async def change_own_password(body: PasswordChangeBody, request: Request) -> dict[str, Any]:
    p = _user_principal(request, session_only=True, why="Change your password from the web UI")
    svc = _svc(request)
    if not await svc.verify_user_password(p.user_id, body.current_password):
        raise HTTPException(status_code=400, detail="Current password is not correct")
    try:
        pw.check_password_rules(body.new_password, p.username)
    except pw.PasswordRuleError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit(request, "user.password_change", "user", p.user_id)
    revoked = await svc.set_password(p.user_id, body.new_password, keep_session_hash=p.session_hash)
    return {"ok": True, "other_sessions_revoked": revoked}


# ------------------------------------------------------------------ own API tokens


@router.get("/auth/tokens")
async def list_own_tokens(request: Request) -> list[dict[str, Any]]:
    p = _user_principal(request)
    return await _svc(request).list_tokens(p.user_id)


@router.post("/auth/tokens", status_code=201)
async def create_own_token(body: TokenBody, request: Request) -> dict[str, Any]:
    p = _user_principal(request, session_only=True,
                        why="Create API tokens from the web UI (a token cannot make tokens)")
    svc = _svc(request)
    try:
        svc.validate_token_request(body.name, body.expires_in_days)
    except AccessError as e:
        raise _err(e)
    if p.workspace_id is None or p.role is None:  # 6.5: a token is bound to the session's current workspace
        raise HTTPException(status_code=409, detail="Switch to a workspace you are a member of first")
    await audit(request, "token.create", "user", p.user_id,
                details={"name": body.name.strip(), "expires_in_days": body.expires_in_days,
                         "workspace_id": p.workspace_id})
    try:
        raw, view = await svc.create_token(p.user_id, body.name, body.expires_in_days, workspace_id=p.workspace_id)
    except AccessError as e:
        raise _err(e)
    return {**view, "token": raw, "note": "Shown once. Store it now; AgentOS keeps only a hash."}


@router.delete("/auth/tokens/{token_id}")
async def revoke_own_token(token_id: str, request: Request) -> dict[str, Any]:
    p = _user_principal(request)
    svc = _svc(request)
    if not any(t["token_id"] == token_id for t in await svc.list_tokens(p.user_id)):
        raise HTTPException(status_code=404, detail="Token not found")
    await audit(request, "token.revoke", "api_token", token_id, details={"owner": p.user_id})
    return await svc.revoke_token(token_id, user_id=p.user_id)


# ------------------------------------------------------------------ users (admin)


@router.get("/users")
async def list_users(request: Request) -> list[dict[str, Any]]:
    svc = _svc(request)
    return [svc.public_user(u) for u in await svc.list_users()]


@router.post("/users", status_code=201)
async def create_user(body: UserCreateBody, request: Request) -> dict[str, Any]:
    _refuse_pat(request, "Create users from the web UI (an API token cannot create password logins)")
    svc = _svc(request)
    try:
        svc.validate_new_user(body.username, body.display_name, body.role, body.password)
    except AccessError as e:
        raise _err(e)
    if await svc.find_user(body.username) is not None:
        raise HTTPException(status_code=409, detail="A user with this username already exists")
    await audit(request, "user.create", "user", body.username.strip().lower(), details={"role": body.role})
    try:
        return await svc.create_user(body.username, body.display_name, body.role, body.password)
    except AccessError as e:
        await audit_best_effort(request.app, "user.create", "user", body.username.strip().lower(), outcome="failed",
                                actor=_principal(request).actor, source=source_of(request))
        raise _err(e)


@router.put("/users/{user_id}")
async def update_user(user_id: str, body: UserUpdateBody, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    try:
        before, after = await svc.update_user(user_id, display_name=body.display_name, role=body.role,
                                              disabled=body.disabled, email=body.email, groups=body.groups,
                                              break_glass=body.break_glass, dry_run=True)
    except AccessError as e:
        raise _err(e)
    if before["role"] != after["role"]:
        await audit(request, "user.role_change", "user", user_id,
                    details={"from": before["role"], "to": after["role"]})
    if before["disabled"] != after["disabled"]:
        await audit(request, "user.disable" if after["disabled"] else "user.enable", "user", user_id)
    if before["display_name"] != after["display_name"]:
        await audit(request, "user.update", "user", user_id, details={"field": "display_name"})
    if before.get("email") != after.get("email"):
        await audit(request, "user.update", "user", user_id, details={"field": "email"})
    if before.get("groups") != after.get("groups"):
        await audit(request, "user.update", "user", user_id,
                    details={"field": "groups", "from": before.get("groups"), "to": after.get("groups")})
    if before.get("break_glass") != after.get("break_glass"):
        await audit(request, "user.break_glass", "user", user_id,
                    details={"from": before.get("break_glass"), "to": after.get("break_glass")})
    try:
        return (await svc.update_user(user_id, display_name=body.display_name, role=body.role,
                                      disabled=body.disabled, email=body.email, groups=body.groups,
                                      break_glass=body.break_glass))[1]
    except AccessError as e:
        raise _err(e)


@router.post("/users/{user_id}/approve")
async def approve_user(user_id: str, body: ApproveBody, request: Request) -> dict[str, Any]:
    """Approve a sign-up request and choose its role (it becomes a member of the "default" workspace)."""
    svc = _svc(request)
    try:
        await svc.approve_user(user_id, body.role, dry_run=True)
    except AccessError as e:
        raise _err(e)
    await audit(request, "user.approve", "user", user_id, details={"role": body.role})
    try:
        return await svc.approve_user(user_id, body.role)
    except AccessError as e:
        raise _err(e)


@router.post("/users/{user_id}/reject")
async def reject_user(user_id: str, request: Request) -> dict[str, Any]:
    """Reject a sign-up request: the pending account is deleted (the username becomes free again)."""
    svc = _svc(request)
    try:
        u = await svc.reject_user(user_id, dry_run=True)
    except AccessError as e:
        raise _err(e)
    await audit(request, "user.reject", "user", user_id, details={"username": u["username"]})
    try:
        await svc.reject_user(user_id)
    except AccessError as e:
        raise _err(e)
    return {"rejected": True, "username": u["username"]}


@router.post("/users/{user_id}/mfa/reset")
async def reset_user_mfa(user_id: str, request: Request) -> dict[str, Any]:
    """6.4: admin removes a user's MFA (lost phone); an admin then has to enrol again at the next login."""
    if await _svc(request).get_user(user_id) is None:
        raise HTTPException(status_code=404, detail="User not found")
    await audit(request, "mfa.reset", "user", user_id)
    return {"reset": await _mfa(request).disable(user_id)}


@router.post("/users/{user_id}/password")
async def reset_password(user_id: str, body: PasswordResetBody, request: Request) -> dict[str, Any]:
    _refuse_pat(request, "Reset passwords from the web UI (an API token cannot set passwords)")
    svc = _svc(request)
    u = await svc.get_user(user_id)
    if u is None:
        raise HTTPException(status_code=404, detail="User not found")
    try:
        pw.check_password_rules(body.new_password, u["username"])
    except pw.PasswordRuleError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit(request, "user.password_reset", "user", user_id)
    revoked = await svc.set_password(user_id, body.new_password)
    return {"ok": True, "sessions_revoked": revoked}


@router.get("/users/{user_id}/tokens")
async def list_user_tokens(user_id: str, request: Request) -> list[dict[str, Any]]:
    if await _svc(request).get_user(user_id) is None:
        raise HTTPException(status_code=404, detail="User not found")
    return await _svc(request).list_tokens(user_id)


@router.delete("/users/{user_id}/tokens/{token_id}")
async def revoke_user_token(user_id: str, token_id: str, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    if not any(t["token_id"] == token_id for t in await svc.list_tokens(user_id)):
        raise HTTPException(status_code=404, detail="Token not found")
    await audit(request, "token.revoke", "api_token", token_id, details={"owner": user_id})
    return await svc.revoke_token(token_id, user_id=user_id)


# ------------------------------------------------------------------ access policy (admin)


@router.get("/access/policy")
async def get_access_policy(request: Request) -> dict[str, Any]:
    return await _svc(request).access_policy()


@router.put("/access/policy")
async def put_access_policy(body: AccessPolicyBody, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    try:
        before, after = await svc.set_access_policy(allow_signup=body.allow_signup,
                                                    require_admin_mfa=body.require_admin_mfa, dry_run=True)
    except AccessError as e:
        raise _err(e)
    changed = {k: {"from": before[k], "to": after[k]} for k in ("allow_signup", "require_admin_mfa")
               if before[k] != after[k]}
    if changed:
        await audit(request, "access_policy.update", "settings", "access_policy", details=changed)
        try:
            await svc.set_access_policy(allow_signup=body.allow_signup, require_admin_mfa=body.require_admin_mfa)
        except AccessError as e:
            raise _err(e)
    return await svc.access_policy()


# ------------------------------------------------------------------ legacy local token (admin)


def _legacy_source() -> dict[str, Any]:
    import os

    from agentos_server.auth import default_token_path

    if os.environ.get("AGENTOS_API_TOKEN", "").strip():
        return {"source": "env", "path": None, "can_rotate": False}
    return {"source": "file", "path": str(default_token_path()), "can_rotate": True}


@router.get("/access/legacy-token")
async def legacy_token_status(request: Request) -> dict[str, Any]:
    """Status only; the token value is never returned here."""
    return {"enabled": not await _svc(request).legacy_token_disabled(max_age_s=0), **_legacy_source()}


@router.put("/access/legacy-token")
async def set_legacy_token(body: LegacyTokenBody, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    if not body.enabled and not await svc.has_enabled_admin():
        raise HTTPException(status_code=409, detail="Create an enabled admin user before disabling the legacy token")
    await audit(request, "legacy_token.enable" if body.enabled else "legacy_token.disable", "api",
                "legacy-local-token")
    try:
        await svc.set_legacy_token_disabled(not body.enabled)
    except AccessError as e:
        raise _err(e)
    return await legacy_token_status(request)


@router.post("/access/legacy-token/rotate")
async def rotate_legacy_token(request: Request) -> dict[str, Any]:
    info = _legacy_source()
    if not info["can_rotate"]:
        raise HTTPException(status_code=409,
                            detail="The token comes from AGENTOS_API_TOKEN; change that variable instead")
    from pathlib import Path

    from agentos.storage.atomic import atomic_write_text

    new = secrets.token_urlsafe(32)
    await audit(request, "legacy_token.rotate", "api", "legacy-local-token")
    atomic_write_text(Path(info["path"]), new + "\n", private=True, encoding="ascii")
    request.app.state.api_token = new
    return {"token": new, "path": info["path"],
            "note": "Shown once. Scripts that read the token file pick it up; the old token no longer works."}
