"""6.6a: key management status and rotation (instance admins).

``GET  /api/v2/system/kms``         provider, key id, mode, cache TTL, health, keyring versions (no ciphertext, no key
                                    material), whether the local fallback is enabled.
``POST /api/v2/system/kms/rotate``  rewrap every data key under the configured key (same audited operation as
                                    ``agentos kms rotate``); browser session only (CSRF). Migration is CLI only.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from agentos.governance.audit import AuditUnavailable
from agentos.security.kms import KeyUnavailableError
from agentos_server.audit_support import AUDIT_503, actor_of, source_of

router = APIRouter(tags=["v2-kms"])


def _keys(request: Request) -> Any:
    keys = getattr(request.app.state, "keys", None)
    if keys is None:
        raise HTTPException(status_code=503, detail="Key manager not configured")
    return keys


@router.get("/system/kms")
async def kms_status(request: Request) -> dict[str, Any]:
    keys = _keys(request)
    await keys.load()  # pick up a rotation done by the CLI meanwhile (retired versions keep working until purged)
    out = keys.status()
    try:
        keys.provider.health()
        out["health"] = "ok"
    except KeyUnavailableError as e:
        out["health"] = e.code
    last = None
    for s in out["scopes"]:
        for v in s["versions"]:
            if v.get("created_by") not in (None, "create") and (last is None or str(v.get("created_at")) > last):
                last = str(v.get("created_at"))
    out["last_rotation"] = last
    return out


@router.post("/system/kms/rotate")
async def kms_rotate(request: Request) -> dict[str, Any]:
    p = getattr(request.state, "principal", None)
    if p is None or getattr(p, "kind", None) != "session":
        raise HTTPException(status_code=403, detail="Key rotation needs a browser session (API tokens cannot rotate)")
    keys = _keys(request)
    from agentos.security.kms.ops import rotate_instance

    try:
        res = await rotate_instance(request.app.state.workspaces, keys, by=actor_of(request),
                                    source=source_of(request))
    except AuditUnavailable:
        raise HTTPException(status_code=503, detail=AUDIT_503) from None
    return {"rotated": len(res["rotated"]), "key_id": res["key_id"]}
