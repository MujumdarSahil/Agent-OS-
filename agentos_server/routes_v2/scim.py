"""6.4 SCIM 2.0 endpoints for the IdP (capability ``scim_bearer``). Design and threats: docs/evidence/6.4.md (T-55..T-57).

Base: /api/v2/scim/v2  (reachable through AGENTOS_PUBLIC_HOSTS, owner decision D1)

- GET                 /ServiceProviderConfig
- GET, POST           /Users             (filter: userName / externalId / id eq "...")
- GET, PUT, PATCH, DELETE /Users/{user_id}
- GET, POST           /Groups            (filter: displayName / externalId / id eq "...")
- GET, PUT, PATCH, DELETE /Groups/{group_id}

Every request needs ``Authorization: Bearer aos_scim_...`` (an admin-created SCIM token; only its SHA-256 is stored).
A session cookie or an AgentOS API token grants nothing here. Writes are audited with actor ``scim:<token name>``
BEFORE they are applied (fail closed; creates name the userName / displayName). Role and enabled
changes they cause (group rules, deprovisioning) are audited as user.role_change / user.disable / user.enable.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from agentos_server.audit_support import audit, audit_best_effort

router = APIRouter(tags=["v2-scim"])

BASE = "/scim/v2"
MEDIA = "application/scim+json"
MAX_BODY = 1_048_576


def _resp(body: Any, status: int = 200, headers: Optional[dict[str, str]] = None) -> JSONResponse:
    return JSONResponse(body, status_code=status, media_type=MEDIA,
                        headers={"Cache-Control": "no-store", **(headers or {})})


def _error(e: Any) -> JSONResponse:
    headers = {"WWW-Authenticate": 'Bearer realm="agentos-scim"'} if e.status == 401 else None
    return _resp(e.body(), e.status, headers)


async def _auth(request: Request) -> Any:
    from agentos.security.access.sso.scim import SCIMError

    rt = getattr(request.app.state, "sso", None)
    if rt is None:
        raise SCIMError(503, "SCIM is not available on this server")
    auth = request.headers.get("authorization", "")
    raw = auth[7:].strip() if auth[:7].lower() == "bearer " else None
    tok = await rt.scim_tokens.verify(raw)
    if tok is None:
        raise SCIMError(401, "A valid SCIM bearer token is required")
    request.state.scim_actor = f"scim:{tok['name']}"
    return rt


async def _body(request: Request) -> Any:
    from agentos.security.access.sso.scim import SCIMError

    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise SCIMError(413, "Body too large", "tooMany")
    try:
        return json.loads(raw or b"null")
    except (ValueError, UnicodeDecodeError):
        raise SCIMError(400, "Body must be JSON", "invalidSyntax") from None


async def _audit_events(request: Request, svc: Any) -> None:
    for ev in svc.events:
        await audit_best_effort(request.app, ev["action"], "user", ev["user_id"], details=ev["details"],
                                actor=request.state.scim_actor, source="api")


async def _run(request: Request, fn: Any) -> Response:
    from agentos.security.access.sso.scim import SCIMError

    try:
        rt = await _auth(request)
        svc = rt.scim
        try:
            return await fn(svc)
        finally:
            await _audit_events(request, svc)
    except SCIMError as e:
        return _error(e)


async def _audit(request: Request, action: str, target_type: str, target_id: str, **details: Any) -> None:
    await audit(request, action, target_type, target_id, actor=request.state.scim_actor, source="api",
                details=details or None)


# ------------------------------------------------------------------ discovery


@router.get(BASE + "/ServiceProviderConfig")
async def service_provider_config(request: Request) -> Response:
    async def fn(_svc: Any) -> Response:
        return _resp({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": True}, "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
            "filter": {"supported": True, "maxResults": 200}, "changePassword": {"supported": False},
            "sort": {"supported": False}, "etag": {"supported": False},
            "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token",
                                       "description": "AgentOS SCIM token (Settings > Single sign-on)"}]})
    return await _run(request, fn)


# ------------------------------------------------------------------ users


@router.get(BASE + "/Users")
async def list_users(request: Request, filter: Optional[str] = None,  # noqa: A002
                     startIndex: Optional[str] = None, count: Optional[str] = None) -> Response:  # noqa: N803
    async def fn(svc: Any) -> Response:
        return _resp(await svc.list_users(filter, startIndex, count))
    return await _run(request, fn)


@router.post(BASE + "/Users")
async def create_user(request: Request) -> Response:
    async def fn(svc: Any) -> Response:
        body = await _body(request)
        name = body.get("userName") if isinstance(body, dict) and isinstance(body.get("userName"), str) else "?"
        await _audit(request, "user.create", "user", f"scim:{name[:254]}", via="scim")
        out = await svc.create_user(body)
        return _resp(out, 201, {"Location": f"Users/{out['id']}"})
    return await _run(request, fn)


@router.get(BASE + "/Users/{user_id}")
async def get_user(request: Request, user_id: str) -> Response:
    async def fn(svc: Any) -> Response:
        return _resp(await svc.get_user(user_id))
    return await _run(request, fn)


@router.put(BASE + "/Users/{user_id}")
async def replace_user(request: Request, user_id: str) -> Response:
    async def fn(svc: Any) -> Response:
        body = await _body(request)
        await svc.get_user(user_id)  # 404 before anything is audited
        await _audit(request, "user.update", "user", user_id, via="scim", op="replace")
        return _resp(await svc.replace_user(user_id, body))
    return await _run(request, fn)


@router.patch(BASE + "/Users/{user_id}")
async def patch_user(request: Request, user_id: str) -> Response:
    async def fn(svc: Any) -> Response:
        body = await _body(request)
        await svc.get_user(user_id)
        await _audit(request, "user.update", "user", user_id, via="scim", op="patch")
        return _resp(await svc.patch_user(user_id, body))
    return await _run(request, fn)


@router.delete(BASE + "/Users/{user_id}")
async def delete_user(request: Request, user_id: str) -> Response:
    async def fn(svc: Any) -> Response:
        await svc.get_user(user_id)
        await _audit(request, "user.deprovision", "user", user_id, via="scim")
        await svc.delete_user(user_id)
        return Response(status_code=204)
    return await _run(request, fn)


# ------------------------------------------------------------------ groups


@router.get(BASE + "/Groups")
async def list_groups(request: Request, filter: Optional[str] = None,  # noqa: A002
                      startIndex: Optional[str] = None, count: Optional[str] = None) -> Response:  # noqa: N803
    async def fn(svc: Any) -> Response:
        return _resp(await svc.list_groups(filter, startIndex, count))
    return await _run(request, fn)


@router.post(BASE + "/Groups")
async def create_group(request: Request) -> Response:
    async def fn(svc: Any) -> Response:
        body = await _body(request)
        name = body.get("displayName") if isinstance(body, dict) and isinstance(body.get("displayName"), str) else "?"
        await _audit(request, "scim.group_create", "scim_group", name[:256])
        out = await svc.create_group(body)
        return _resp(out, 201, {"Location": f"Groups/{out['id']}"})
    return await _run(request, fn)


@router.get(BASE + "/Groups/{group_id}")
async def get_group(request: Request, group_id: str) -> Response:
    async def fn(svc: Any) -> Response:
        return _resp(await svc.get_group(group_id))
    return await _run(request, fn)


@router.put(BASE + "/Groups/{group_id}")
async def replace_group(request: Request, group_id: str) -> Response:
    async def fn(svc: Any) -> Response:
        body = await _body(request)
        await svc.get_group(group_id)
        await _audit(request, "scim.group_update", "scim_group", group_id, op="replace")
        return _resp(await svc.replace_group(group_id, body))
    return await _run(request, fn)


@router.patch(BASE + "/Groups/{group_id}")
async def patch_group(request: Request, group_id: str) -> Response:
    async def fn(svc: Any) -> Response:
        body = await _body(request)
        await svc.get_group(group_id)
        await _audit(request, "scim.group_update", "scim_group", group_id, op="patch")
        return _resp(await svc.patch_group(group_id, body))
    return await _run(request, fn)


@router.delete(BASE + "/Groups/{group_id}")
async def delete_group(request: Request, group_id: str) -> Response:
    async def fn(svc: Any) -> Response:
        await svc.get_group(group_id)
        await _audit(request, "scim.group_delete", "scim_group", group_id)
        await svc.delete_group(group_id)
        return Response(status_code=204)
    return await _run(request, fn)
