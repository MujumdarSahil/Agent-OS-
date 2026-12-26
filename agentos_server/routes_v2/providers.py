"""
Provider management and fallback policy endpoints (/api/v2/providers).
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any, Dict, Iterable, List, Literal, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from agentos.integrations.llm.provider_keys import NO_KEY, provider_key
from agentos.storage.system_settings import get_trusted_private_hosts
from agentos.integrations.llm.local_verification import (
    get_cached_local_verification,
    verify_local_endpoint,
    verify_local_endpoint_cached,
)
from agentos.integrations.llm.provider_registry import PROVIDER_REGISTRY, resolve_provider_base_url
from agentos.integrations.llm.router_factory import (
    check_ollama_reachable,
    discover_ollama_models,
    set_fallback_policy_cache,
)
from agentos.storage.models import ProviderConfigRecord
from agentos_server.audit_support import audit, audit_best_effort, source_of
from agentos_server.routes_v2.models import (
    DiscoveredModelResponse,
    FallbackPolicyItem,
    FallbackPolicyUpdateRequest,
    LocalProviderCreateRequest,
    ProviderTestRequest,
    ProviderTestResult,
    V2ProviderStatusResponse,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/providers", tags=["v2-providers"])


async def _verify_local_for_display(api_base: str, trusted: Iterable[str]) -> tuple[bool, str]:
    cached = get_cached_local_verification(api_base, trusted)
    if cached is not None:
        return cached
    return await asyncio.to_thread(verify_local_endpoint_cached, api_base, trusted_private_hosts=trusted)


@router.get("", response_model=List[V2ProviderStatusResponse])
async def list_providers(request: Request) -> List[V2ProviderStatusResponse]:
    """
    Returns provider catalog annotated with configuration status.
    DOES NO NETWORK CALLS (reachability is verified exclusively via test-connection).
    """
    vault = request.app.state.vault
    vault_keys = {item.name: item for item in await vault.list()}
    usage = getattr(request.app.state, "usage", None)
    plans = dict(getattr(usage, "billing_plans", {}) or {})
    if usage is not None and getattr(usage, "settings", None) is not None:
        try:
            plans = dict((await usage.get_settings()).billing_plans)
        except Exception:
            pass

    trusted = get_trusted_private_hosts()
    result: List[V2ProviderStatusResponse] = []
    seen_names = set()

    for prov in PROVIDER_REGISTRY:
        name = prov["name"]
        seen_names.add(name)
        api_key_env = prov.get("api_key_env")
        api_base_env = prov.get("api_base_env")
        api_base = resolve_provider_base_url(prov)

        # Proven local check (run off event loop using 10s display cache)
        is_local_type = name.startswith("ollama") or bool(prov.get("provider_type") in ("ollama", "local_openai"))
        if prov.get("hosted_relay"):
            # Hosted relays (e.g. omniroute) forward to cloud models and NEVER count as local (T-13).
            is_local = False
            local_reason = "not local: hosted relay"
        elif api_base:
            is_loc, loc_reason = await _verify_local_for_display(api_base, trusted)
            is_local = is_loc
            local_reason = "local" if is_loc else f"not local: {loc_reason}"
        else:
            is_local = False
            local_reason = "not local: cloud endpoint"

        # Key configured check:
        # A local-type provider (ollama, local_openai) that fails the local check is NOT "key configured"
        # (it cannot be used for anything until the address is fixed).
        if is_local_type:
            api_key_configured = is_local
        else:
            api_key_configured = (prov.get("api_key_env") is None)
            if not api_key_configured:
                if name in vault_keys or provider_key(api_key_env):
                    api_key_configured = True

        result.append(
            V2ProviderStatusResponse(
                name=name,
                display_name=prov.get("display_name", name),
                litellm_model=prov["litellm_model"],
                priority=prov["priority"],
                tags=prov["tags"],
                api_key_configured=api_key_configured,
                api_key_env=api_key_env,
                api_base_env=api_base_env,
                is_local=is_local,
                billing_plan=plans.get(name),
                local_reason=local_reason,
                provider_type="ollama" if name.startswith("ollama") else None,
                supports_tools=True if name in ("ollama_qwen", "ollama_llama") else ("tools" in prov.get("tags", [])),
                api_base=api_base,
            )
        )

    # Include custom local/remote providers configured in storage
    storage = request.app.state.storage
    if getattr(storage, "provider_configs", None) is not None:
        try:
            custom_records = await storage.provider_configs.list()
            for rec in custom_records:
                if rec.name in seen_names:
                    continue
                seen_names.add(rec.name)
                api_base = resolve_provider_base_url(rec)

                is_rec_local_type = bool(rec.provider_type in ("ollama", "local_openai")) or rec.name.startswith("ollama")
                if api_base:
                    is_loc, loc_reason = await _verify_local_for_display(api_base, trusted)
                    is_local = is_loc
                    local_reason = "local" if is_loc else f"not local: {loc_reason}"
                else:
                    is_local = False
                    local_reason = "not local: no base URL"

                # A local-type provider that fails the local check is NOT "key configured"
                api_key_configured = is_local if is_rec_local_type else True

                tags = rec.tags or (["local", "free"] if is_local else ["custom"])
                if rec.supports_tools and "tools" not in tags:
                    tags = list(tags) + ["tools"]

                result.append(
                    V2ProviderStatusResponse(
                        name=rec.name,
                        display_name=rec.display_name or rec.name,
                        litellm_model=rec.litellm_model or f"openai/{rec.name}",
                        priority=rec.order,
                        tags=tags,
                        api_key_configured=api_key_configured,
                        api_key_env=None,
                        api_base_env=None,
                        is_local=is_local,
                        billing_plan=plans.get(rec.name),
                        local_reason=local_reason,
                        provider_type=rec.provider_type,
                        supports_tools=bool(rec.supports_tools),
                        api_base=api_base,
                    )
                )
        except Exception as e:
            logger.debug("Failed listing custom provider configs: %s", e)

    return result


class BillingPlanRequest(BaseModel):
    plan: Literal["free", "paid", "default"]


@router.put("/{name}/billing-plan")
async def put_billing_plan(name: str, req: BillingPlanRequest, request: Request) -> Dict[str, Any]:
    """3.3 (0a): admin billing plan of a provider. "free" -> its calls cost $0 (price source plan_free), so a USD
    budget never blocks it; "paid" -> the registry free-tier tag is ignored; "default" -> as the registry says.
    Audited before it applies (503 and nothing changes if the entry cannot be written)."""
    if not any(p["name"] == name for p in PROVIDER_REGISTRY):
        raise HTTPException(status_code=404, detail=f"Provider {name!r} is not in the provider registry")
    usage = getattr(request.app.state, "usage", None)
    if usage is None or getattr(usage, "settings", None) is None:
        raise HTTPException(status_code=503, detail="Usage settings store is not configured")
    settings = await usage.get_settings()
    old = settings.billing_plans.get(name, "default")
    await audit(request, "provider.billing_plan.update", "provider", name, details={"old": old, "new": req.plan})
    plans = dict(settings.billing_plans)
    if req.plan == "default":
        plans.pop(name, None)
    else:
        plans[name] = req.plan
    await usage.put_settings(settings.model_copy(update={"billing_plans": plans}))
    return {"name": name, "billing_plan": plans.get(name)}


@router.post("/test-connection", response_model=ProviderTestResult)
async def test_connection(req: ProviderTestRequest, request: Request) -> ProviderTestResult:
    """
    Server-side connectivity test for a specific provider.
    Security:
    - Only calls registry-known provider endpoints or localhost Ollama (SSRF defense).
    - Returns ONLY ok/error and error class. NEVER returns the key or raw response body.
    """
    storage = request.app.state.storage
    provider = next((p for p in PROVIDER_REGISTRY if p["name"] == req.provider_name), None)
    if not provider and getattr(storage, "provider_configs", None) is not None:
        custom_rec = await storage.provider_configs.get(req.provider_name)
        if custom_rec:
            provider = {
                "name": custom_rec.name,
                "display_name": custom_rec.display_name or custom_rec.name,
                "litellm_model": custom_rec.litellm_model or f"openai/{custom_rec.name}",
                "api_key_env": None,
                "api_base": custom_rec.api_base,
                "provider_type": custom_rec.provider_type,
                "tags": custom_rec.tags or ["local"],
            }
    if not provider:
        raise HTTPException(
            status_code=400,
            detail=f"Provider '{req.provider_name}' is not recognized in the provider registry (SSRF prevention)",
        )

    # 1. Resolve key: passed in request or retrieved from vault or environment
    api_key = req.api_key
    if not api_key:
        vault = request.app.state.vault
        try:
            api_key = await vault.reveal(req.provider_name)
        except Exception:
            if provider.get("api_key_env"):
                api_key = provider_key(provider["api_key_env"])  # F2: this workspace's

    is_local = "local" in provider.get("tags", []) or req.provider_name.startswith("ollama") or provider.get("provider_type") in ("ollama", "local_openai")
    trusted = get_trusted_private_hosts()

    # Rule 1 SSRF check on custom or local base URLs
    target_base = req.api_base_url or resolve_provider_base_url(provider)
    if target_base:
        is_loc, loc_reason = await asyncio.to_thread(
            verify_local_endpoint, target_base, trusted_private_hosts=trusted
        )
        if not is_loc:
            return ProviderTestResult(
                ok=False,
                error_class="SSRFBlockedError",
                message=f"Endpoint is not a verified local server: {loc_reason}",
            )

    if not is_local and not api_key and os.environ.get("AGENTOS_MOCK_LLM") != "1":
        return ProviderTestResult(
            ok=False,
            error_class="MissingCredentialsError",
            message=f"No API key configured for provider '{req.provider_name}'",
        )

    # 2. Local servers (Ollama): a real reachability check in every mode, never an assumed success (3.4 Part 0c)
    if is_local and (req.provider_name.startswith("ollama") or provider.get("provider_type") == "ollama"):
        from agentos.integrations.llm.router_factory import check_ollama_reachable

        if await asyncio.to_thread(check_ollama_reachable, 1.5):
            return ProviderTestResult(ok=True, message="healthy")
        return ProviderTestResult(ok=False, error_class="NotRunning",
                                  message="not running (no answer from the configured Ollama base URL)")

    # 3. Mock mode handling (hosted providers): no call is made
    if os.environ.get("AGENTOS_MOCK_LLM") == "1":
        return ProviderTestResult(ok=True, message="mock mode: not contacted")

    # 3. Live connectivity probe
    try:
        import litellm

        kwargs = {
            "model": provider["litellm_model"],
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 1,
            "timeout": 10.0,
        }
        if api_key:
            kwargs["api_key"] = api_key
        elif not str(provider["litellm_model"]).startswith("ollama"):
            kwargs["api_key"] = NO_KEY  # never the environment key LiteLLM would pick by itself
        if req.api_base_url:
            # Only allow localhost/127.0.0.1 for custom base URLs in 1.4
            if not req.api_base_url.startswith(("http://localhost", "http://127.0.0.1", "https://localhost", "https://127.0.0.1")):
                raise ValueError("Custom base URLs are restricted to localhost/127.0.0.1")
            kwargs["api_base"] = req.api_base_url

        litellm.completion(**kwargs)
        return ProviderTestResult(ok=True)
    except Exception as err:
        error_class = err.__class__.__name__
        msg = str(err)
        # Redact any accidental secret values from error message
        if api_key and api_key in msg:
            msg = msg.replace(api_key, "[REDACTED]")
        return ProviderTestResult(ok=False, error_class=error_class, message=msg)


@router.get("/fallback", response_model=List[FallbackPolicyItem])
async def get_fallback_policy(request: Request) -> List[FallbackPolicyItem]:
    """Returns the persistent fallback policy."""
    storage = request.app.state.storage
    records = await storage.provider_configs.list()
    if records:
        sorted_records = sorted(records, key=lambda r: r.order)
        result: List[FallbackPolicyItem] = []
        for r in sorted_records:
            prov = next((p for p in PROVIDER_REGISTRY if p["name"] == r.name), None)
            result.append(
                FallbackPolicyItem(
                    name=r.name,
                    order=r.order,
                    enabled=r.enabled,
                    timeout_s=r.timeout_s,
                    display_name=prov.get("display_name", r.name) if prov else r.name,
                    litellm_model=prov.get("litellm_model") if prov else None,
                )
            )
        return result

    # Default policy: registry priority order; paid/unavailable entries start disabled (2.4c).
    default_items: List[FallbackPolicyItem] = []
    for idx, prov in enumerate(sorted(PROVIDER_REGISTRY, key=lambda p: p["priority"])):
        default_items.append(
            FallbackPolicyItem(
                name=prov["name"],
                order=idx + 1,
                enabled=prov.get("default_enabled", True),
                timeout_s=None,
                display_name=prov.get("display_name", prov["name"]),
                litellm_model=prov["litellm_model"],
            )
        )
    return default_items


@router.put("/fallback", response_model=List[FallbackPolicyItem])
async def update_fallback_policy(
    req: FallbackPolicyUpdateRequest, request: Request
) -> List[FallbackPolicyItem]:
    """
    Updates the fallback policy: persists to storage and updates in-memory router cache.
    """
    storage = request.app.state.storage
    # 3.1: enabled/disabled providers and their order; no keys or values
    await audit(request, "provider.fallback.update", "provider_policy", "fallback", details={
        "enabled": [i.name for i in sorted(req.items, key=lambda x: x.order) if i.enabled][:50],
        "disabled": sorted(i.name for i in req.items if not i.enabled)[:50],
    })

    # 1. Persist each provider config record to storage
    for item in req.items:
        record = ProviderConfigRecord(
            name=item.name,
            order=item.order,
            enabled=item.enabled,
            timeout_s=item.timeout_s,
        )
        await storage.provider_configs.put(record)

    # 2. Update the in-memory fallback policy cache for the synchronous router hook
    set_fallback_policy_cache([item.model_dump() for item in req.items])
    request.app.state.fallback_policy_cache = req.items

    return req.items


@router.get("/ollama/discover", response_model=List[DiscoveredModelResponse])
async def discover_ollama(request: Request) -> List[DiscoveredModelResponse]:
    """Discover installed models from the configured Ollama base URL."""
    base_url = resolve_provider_base_url({"name": "ollama_qwen"}) or "http://localhost:11434"
    raw_models = await asyncio.to_thread(discover_ollama_models, base_url, 1.5)
    return [DiscoveredModelResponse(**m) for m in raw_models]


@router.post("/local", response_model=Dict[str, Any])
async def add_local_provider(body: LocalProviderCreateRequest, request: Request) -> Dict[str, Any]:
    """Add a local model provider (Ollama or local_openai: LM Studio, llama.cpp). Admin only, audited."""
    trusted = get_trusted_private_hosts()
    is_loc, loc_reason = await asyncio.to_thread(
        verify_local_endpoint, body.api_base, trusted_private_hosts=trusted
    )
    if not is_loc:
        raise HTTPException(
            status_code=400,
            detail=f"Base URL {body.api_base!r} is not a verified local endpoint: {loc_reason}",
        )

    storage = request.app.state.storage
    if getattr(storage, "provider_configs", None) is None:
        raise HTTPException(status_code=503, detail="Storage provider_configs repository is not configured")

    clean_name = body.name.strip().lower().replace(" ", "_")
    if body.provider_type == "ollama" and not clean_name.startswith("ollama_"):
        clean_name = f"ollama_{clean_name}"
    elif body.provider_type == "local_openai" and not clean_name.startswith("local_openai_"):
        clean_name = f"local_openai_{clean_name}"

    litellm_model = body.litellm_model
    if not litellm_model:
        if body.provider_type == "ollama":
            model_tag = clean_name.removeprefix("ollama_")
            litellm_model = f"ollama/{model_tag}"
        else:
            litellm_model = f"openai/{clean_name}"

    tags = ["local", "free"]
    if body.supports_tools:
        tags.append("tools")

    existing_configs = await storage.provider_configs.list()
    order = body.order or (len(existing_configs) + 1)
    record = ProviderConfigRecord(
        name=clean_name,
        order=order,
        enabled=True,
        timeout_s=None,
        provider_type=body.provider_type,
        display_name=body.display_name or clean_name,
        litellm_model=litellm_model,
        api_base=body.api_base.rstrip("/"),
        supports_tools=body.supports_tools,
        tags=tags,
    )

    await audit(
        request,
        "provider.local.add",
        "provider",
        clean_name,
        details={
            "provider_type": body.provider_type,
            "api_base": body.api_base,
            "litellm_model": litellm_model,
            "supports_tools": body.supports_tools,
        },
    )

    await storage.provider_configs.put(record)

    all_configs = await storage.provider_configs.list()
    set_fallback_policy_cache([c.model_dump() for c in all_configs])
    request.app.state.fallback_policy_cache = all_configs

    return record.model_dump()


@router.delete("/local/{name}", response_model=Dict[str, bool])
async def delete_local_provider(name: str, request: Request) -> Dict[str, bool]:
    """Delete a custom local provider. Admin only, audited."""
    storage = request.app.state.storage
    if getattr(storage, "provider_configs", None) is None:
        raise HTTPException(status_code=503, detail="Storage provider_configs repository is not configured")

    rec = await storage.provider_configs.get(name)
    if not rec:
        raise HTTPException(status_code=404, detail=f"Local provider {name!r} not found")

    await audit(request, "provider.local.delete", "provider", name, details={"provider_type": rec.provider_type})
    await storage.provider_configs.delete(name)

    all_configs = await storage.provider_configs.list()
    set_fallback_policy_cache([c.model_dump() for c in all_configs])
    request.app.state.fallback_policy_cache = all_configs

    return {"deleted": True}
