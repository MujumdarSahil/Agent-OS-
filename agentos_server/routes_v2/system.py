"""
System settings routes (/api/v2/system).
Manages offline mode, data residency, and trusted local model servers.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

from fastapi import APIRouter, HTTPException, Request

from agentos.storage.system_settings import (
    SystemSettings,
    get_system_settings_cache,
    is_offline_mode,
    set_system_settings_cache,
)
from agentos_server.audit_support import audit
from agentos_server.routes_v2.models import (
    SystemSettingsResponse,
    SystemSettingsUpdateRequest,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/system", tags=["v2-system"])


@router.get("/settings", response_model=SystemSettingsResponse)
async def get_system_settings(request: Request) -> SystemSettingsResponse:
    storage = request.app.state.storage
    if getattr(storage, "system_settings", None) is not None:
        settings = await storage.system_settings.get()
    else:
        settings = get_system_settings_cache()
    return SystemSettingsResponse(
        offline_mode=settings.offline_mode or is_offline_mode(),
        confidential_local_only=settings.confidential_local_only,
        share_provider_keys=settings.share_provider_keys,
        trusted_private_hosts=settings.trusted_private_hosts,
    )


@router.put("/settings", response_model=SystemSettingsResponse)
async def update_system_settings(
    body: SystemSettingsUpdateRequest, request: Request
) -> SystemSettingsResponse:
    storage = request.app.state.storage
    if getattr(storage, "system_settings", None) is None:
        raise HTTPException(status_code=503, detail="System settings repository is not configured")

    cur = await storage.system_settings.get()
    updates: Dict[str, Any] = {}
    if body.offline_mode is not None:
        updates["offline_mode"] = body.offline_mode
    if body.confidential_local_only is not None:
        updates["confidential_local_only"] = body.confidential_local_only
    if body.share_provider_keys is not None:
        updates["share_provider_keys"] = body.share_provider_keys
    if body.trusted_private_hosts is not None:
        updates["trusted_private_hosts"] = body.trusted_private_hosts

    new_settings = cur.model_copy(update=updates)

    # Audited before it applies
    await audit(
        request,
        "system.settings.update",
        "system_settings",
        "global",
        details={
            "old": cur.model_dump(),
            "new": new_settings.model_dump(),
            "changed_keys": list(updates.keys()),
        },
    )

    await storage.system_settings.put(new_settings)
    set_system_settings_cache(new_settings)

    return SystemSettingsResponse(
        offline_mode=new_settings.offline_mode or is_offline_mode(),
        confidential_local_only=new_settings.confidential_local_only,
        share_provider_keys=new_settings.share_provider_keys,
        trusted_private_hosts=new_settings.trusted_private_hosts,
    )


@router.get("/offline-status")
async def get_offline_status(request: Request) -> Dict[str, Any]:
    offline = is_offline_mode()
    return {
        "offline_mode": offline,
        "banner": "Offline mode: no internet connections" if offline else None,
        "self_check": getattr(request.app.state, "offline_self_check", None),
    }
