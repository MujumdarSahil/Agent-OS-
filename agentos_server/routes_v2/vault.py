"""
Credentials Vault endpoints (/api/v2/vault).
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from fastapi import APIRouter, HTTPException, Request
from agentos_server.audit_support import audit, audit_best_effort, source_of

from agentos_server.routes_v2.models import SecretInfoResponse, VaultPutRequest

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/vault", tags=["v2-vault"])


def _refuse_reserved(name: str) -> None:
    """5.1: OAuth tokens, client secrets and PKCE verifiers ("oauth.*") are managed only by the OAuth service."""
    from agentos.integrations.oauth.tokens import is_reserved_secret_name

    if is_reserved_secret_name(name):
        raise HTTPException(status_code=403, detail="Vault entries named 'oauth.*' are reserved for OAuth "
                                                    "connections; manage them under Settings > Connections")


async def _reload_provider_keys(vault: Any, name: str) -> None:
    """F2: a changed provider key applies to this workspace's next call, without a restart."""
    from agentos.integrations.llm.provider_keys import key_env_names, load_workspace_keys
    from agentos.security.workspaces.context import current_workspace

    if name in key_env_names():
        await load_workspace_keys(vault, current_workspace())


@router.get("/keys", response_model=List[SecretInfoResponse])
async def list_vault_keys(request: Request) -> List[SecretInfoResponse]:
    from agentos.integrations.oauth.tokens import is_reserved_secret_name

    vault = request.app.state.vault
    items = [i for i in await vault.list() if not is_reserved_secret_name(i.name)]  # 5.1: OAuth entries hidden
    # Masked form only; plaintext and ciphertext are NEVER returned
    return [
        SecretInfoResponse(
            name=item.name,
            provider=item.provider,
            hint=item.hint,
            key_id=item.key_id,
            created_at=item.created_at.isoformat() if hasattr(item.created_at, "isoformat") else str(item.created_at),
            updated_at=item.updated_at.isoformat() if hasattr(item.updated_at, "isoformat") else str(item.updated_at),
        )
        for item in items
    ]


@router.post("/keys", response_model=SecretInfoResponse)
async def put_vault_key(req: VaultPutRequest, request: Request) -> SecretInfoResponse:
    vault = request.app.state.vault
    if not req.secret.strip():
        raise HTTPException(status_code=400, detail="Secret must not be empty")
    _refuse_reserved(req.name)

    existing = {i.name for i in await vault.list()} if hasattr(vault, "list") else set()
    # 3.1: names only, never the value or any fragment of it
    await audit(request, "vault.secret.set", "secret", req.name,
                details={"provider": req.provider or "", "replaced": req.name in existing})
    info = await vault.put(req.name, req.secret.strip(), req.provider)
    await _reload_provider_keys(vault, req.name)
    return SecretInfoResponse(
        name=info.name,
        provider=info.provider,
        hint=info.hint,
        key_id=info.key_id,
        created_at=info.created_at.isoformat() if hasattr(info.created_at, "isoformat") else str(info.created_at),
        updated_at=info.updated_at.isoformat() if hasattr(info.updated_at, "isoformat") else str(info.updated_at),
    )


@router.delete("/keys/{name}")
async def delete_vault_key(name: str, request: Request) -> Dict[str, bool]:
    _refuse_reserved(name)
    vault = request.app.state.vault
    names = {i.name for i in await vault.list()} if hasattr(vault, "list") else {name}
    if name not in names:
        raise HTTPException(status_code=404, detail=f"Secret '{name}' not found")
    await audit(request, "vault.secret.delete", "secret", name)
    deleted = await vault.delete(name)
    await _reload_provider_keys(vault, name)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Secret '{name}' not found")
    return {"deleted": True}
