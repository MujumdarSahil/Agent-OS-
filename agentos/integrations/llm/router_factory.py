"""
Router Factory - Builds a LiteLLM Router with fallback prioritization
"""

from typing import List, Dict, Any, Optional
import os
import requests
import logging
import litellm
from litellm import Router

from agentos.integrations.llm.provider_keys import NO_KEY, NO_KEY_MESSAGE, provider_key
from agentos.integrations.llm.provider_registry import get_available_providers, PROVIDER_REGISTRY, AgentOSLLMError

# In-memory fallback policy cache for the router override hook.
# Synchronously read by build_router without calling async code.
# 6.5: one cache PER WORKSPACE (provider configs, incl. local model servers' api_base, are workspace data): a router
# built for a run of workspace B never uses workspace A's providers. Key: the bound workspace ("default" when none is
# bound: CLI and v1 callers).
_fallback_policy_caches: Dict[str, List[Dict[str, Any]]] = {}


def _cache_key() -> str:
    from agentos.security.workspaces.context import current_workspace_or_none

    return current_workspace_or_none() or "default"


def set_fallback_policy_cache(cache: Optional[List[Any]]) -> None:
    """Set the bound workspace's fallback policy cache (startup, workspace start, PUT /api/v2/providers/fallback)."""
    key = _cache_key()
    if cache is None:
        _fallback_policy_caches.pop(key, None)
        return
    normalized = []
    for item in cache:
        if hasattr(item, "model_dump"):
            normalized.append(item.model_dump())
        elif isinstance(item, dict):
            normalized.append(dict(item))
        elif hasattr(item, "__dict__"):
            normalized.append(dict(item.__dict__))
    _fallback_policy_caches[key] = normalized


def get_fallback_policy_cache() -> Optional[List[Dict[str, Any]]]:
    """The bound workspace's fallback policy cache (None when that workspace has none loaded)."""
    return _fallback_policy_caches.get(_cache_key())


# Drop parameters that are unsupported by a given provider (e.g. cache_breakpoint on Groq).
# LiteLLM sometimes forwards OpenAI/Anthropic prompt-caching metadata to providers that
# don't support it. Setting this at module load ensures it applies globally for the process.
litellm.drop_params = True

logger = logging.getLogger(__name__)

import functools

@functools.lru_cache(maxsize=1)
def check_ollama_reachable(timeout: float = 1.0) -> bool:
    """
    Lightweight connectivity probe to check if Ollama is reachable (GET <OLLAMA_BASE_URL>/api/tags).
    """
    from agentos.integrations.llm.provider_registry import resolve_provider_base_url
    base_url = resolve_provider_base_url({"name": "ollama_qwen"}) or "http://localhost:11434"
    connect_timeout = min(float(timeout), 0.025)
    try:
        # Fast TCP connect timeout so unreachable local dual-stack ports fail in < 100ms
        response = requests.get(f"{base_url.rstrip('/')}/api/tags", timeout=(connect_timeout, float(timeout)))
        if response.status_code == 200:
            return True
    except Exception as e:
        logger.debug(f"Ollama connectivity probe failed: {e}")
    return False


def discover_ollama_models(base_url: Optional[str] = None, timeout: float = 1.5) -> list[dict[str, Any]]:
    """
    Lightweight discovery of installed models in Ollama (GET <OLLAMA_BASE_URL>/api/tags).
    Detects and records tool-calling support where Ollama reports it.
    """
    from agentos.integrations.llm.provider_registry import resolve_provider_base_url

    base = (base_url or resolve_provider_base_url({"name": "ollama_qwen"}) or "http://localhost:11434").strip()
    connect_timeout = min(float(timeout), 0.15)
    try:
        resp = requests.get(f"{base.rstrip('/')}/api/tags", timeout=(connect_timeout, float(timeout)))
        if resp.status_code != 200:
            return []
        data = resp.json()
        models = data.get("models", [])
        results = []
        for m in models:
            name = m.get("name") or m.get("model") or ""
            if not name:
                continue
            details = m.get("details") or {}
            caps = m.get("capabilities") or []
            supports_tools = False
            if isinstance(caps, list) and "tools" in caps:
                supports_tools = True
            elif isinstance(caps, dict) and caps.get("tools"):
                supports_tools = True
            elif details.get("tools"):
                supports_tools = True
            else:
                family = str(details.get("family", "")).lower()
                families = [str(f).lower() for f in details.get("families", [])]
                lname = name.lower()
                tool_families = ("llama3.1", "llama3.2", "qwen2.5", "mistral", "mixtral", "command-r", "firefunction")
                if any(tf in family or any(tf in f for f in families) or tf in lname for tf in tool_families):
                    supports_tools = True

            clean_tag = name.replace(":", "_").replace(".", "_").replace("-", "_").replace("/", "_")
            results.append({
                "name": name,
                "size": m.get("size"),
                "digest": m.get("digest"),
                "modified_at": m.get("modified_at"),
                "details": details,
                "supports_tools": supports_tools,
                "suggested_provider_name": f"ollama_{clean_tag}",
                "litellm_model": f"ollama/{name}",
            })
        return results
    except Exception as e:
        logger.debug(f"Ollama discovery failed: {e}")
        return []

def build_router(
    preferred_tags: Optional[List[str]] = None,
    provider_configs: Optional[List[Any]] = None,
) -> Router:
    """
    Reads available providers, builds a litellm Router model_list where every
    available provider becomes one model_list entry under a shared model_name group
    ("agentos-default"), with an 'order' parameter for fallback priority.

    Respects synchronous fallback policy overrides from provider_configs or the
    in-memory cache set via set_fallback_policy_cache().
    """
    available_providers = get_available_providers()
    ollama_reachable = check_ollama_reachable()

    # Omit Ollama entries if Ollama is unreachable
    if not ollama_reachable:
        available_providers = [p for p in available_providers if p["api_key_env"] is not None]
        logger.warning(
            "Ollama is unreachable at OLLAMA_BASE_URL. Ollama providers are omitted from fallback chain."
        )

    # Resolve policy overrides from parameter or in-memory cache
    if provider_configs is None:
        provider_configs = get_fallback_policy_cache()

    overrides_by_name: Dict[str, Dict[str, Any]] = {}
    if provider_configs:
        for item in provider_configs:
            d = item.model_dump() if hasattr(item, "model_dump") else dict(item)
            overrides_by_name[d["name"]] = d

        # Incorporate explicitly configured providers from policy configs that provide litellm_model
        # or are known registry entries, as long as a key is configured, or it is local, or AGENTOS_MOCK_LLM=1.
        known_names = {p["name"] for p in available_providers}
        for name, conf in overrides_by_name.items():
            if name not in known_names and conf.get("enabled", True):
                prov = next((p for p in PROVIDER_REGISTRY if p["name"] == name), None)
                litellm_model = conf.get("litellm_model") or (prov.get("litellm_model") if prov else None)

                is_mock = os.environ.get("AGENTOS_MOCK_LLM") == "1"
                is_local = (
                    name.startswith("ollama")
                    or name.startswith("local_openai")
                    or conf.get("provider_type") in ("ollama", "local_openai")
                    or "local" in conf.get("tags", [])
                    or (prov and prov.get("api_key_env") is None)
                )
                has_key = False
                if prov and prov.get("api_key_env"):
                    has_key = bool(provider_key(prov["api_key_env"]))
                elif conf.get("api_key"):
                    has_key = bool(str(conf["api_key"]).strip())

                if litellm_model and (is_mock or is_local or has_key):
                    available_providers.append({
                        "name": name,
                        "display_name": conf.get("display_name") or (prov.get("display_name") if prov else name),
                        "litellm_model": litellm_model,
                        "api_key_env": prov.get("api_key_env") if prov else None,
                        "api_base_env": prov.get("api_base_env") if prov else None,
                        "api_base": conf.get("api_base") or (prov.get("api_base") if prov else None),
                        "provider_type": conf.get("provider_type") or ("ollama" if name.startswith("ollama") else None),
                        "supports_tools": conf.get("supports_tools"),
                        "priority": conf.get("order", 100),
                        "tags": conf.get("tags") or (prov.get("tags", ["custom"]) if prov else ["custom"]),
                    })

    # Filter out disabled providers from overrides
    if overrides_by_name:
        available_providers = [
            p for p in available_providers
            if overrides_by_name.get(p["name"], {}).get("enabled", True)
        ]

    # If completely empty, raise clear error
    if not available_providers:
        if os.environ.get("AGENTOS_MOCK_LLM") == "1":
            available_providers = [{
                "name": "mock-provider",
                "litellm_model": "openai/mock-model",
                "api_key_env": None,
                "api_base_env": None,
                "priority": 100,
                "tags": ["fast"]
            }]
        else:
            raise AgentOSLLMError(
                f"No LLM providers are available: {NO_KEY_MESSAGE}. Please configure at least one API key (in the "
                "workspace's vault; the default workspace may also use .env) or ensure Ollama is running locally."
            )

    # Sort/Reorder based on fallback overrides, preferred tags, and priority
    def get_sort_key(p: Dict[str, Any]):
        override = overrides_by_name.get(p["name"])
        if override is not None and "order" in override:
            return (override["order"], 0, p.get("priority", 100))
        if preferred_tags:
            has_match = any(tag in p.get("tags", []) for tag in preferred_tags)
            match_val = 0 if has_match else 1
            return (1000, match_val, p.get("priority", 100))
        return (1000, 1, p.get("priority", 100))

    sorted_providers = sorted(available_providers, key=get_sort_key)

    # Always ensure at least one Ollama entry is appended last as the ultimate free fallback,
    # unless Ollama is unreachable.
    if ollama_reachable:
        # Check if an Ollama entry is already present in sorted_providers
        has_ollama = any(p["name"].startswith("ollama") for p in sorted_providers)
        if not has_ollama:
            # Find the highest priority Ollama provider from provider registry
            # 2.4c: respects default_enabled (Ollama is off by default; a saved policy can enable it).
            ollama_prov = next((p for p in PROVIDER_REGISTRY
                                if p["name"].startswith("ollama") and p.get("default_enabled", True)), None)
            if ollama_prov:
                sorted_providers.append(ollama_prov)

    # Build the model list for litellm Router
    model_list = []
    for idx, p in enumerate(sorted_providers):
        # Determine API Key and Base URL
        api_key = None
        if p["api_key_env"]:
            api_key = provider_key(p["api_key_env"])

        from agentos.integrations.llm.provider_registry import resolve_provider_base_url

        override = overrides_by_name.get(p["name"])
        merged = dict(p)
        if override and override.get("api_base"):
            merged["api_base"] = override["api_base"]
        api_base = resolve_provider_base_url(merged)

        # Construct litellm_params
        order_val = override["order"] if override and "order" in override else (idx + 1)
        litellm_params = {
            "model": (
                f"openai/{os.environ['AGENTOS_OMNIROUTE_MODEL']}"
                if p["name"] == "omniroute" and os.environ.get("AGENTOS_OMNIROUTE_MODEL")
                else p["litellm_model"]
            ),
            "order": order_val,
        }
        if override and override.get("timeout_s"):
            litellm_params["request_timeout"] = override["timeout_s"]
        if api_key:
            litellm_params["api_key"] = api_key
        elif not str(litellm_params["model"]).startswith("ollama"):
            litellm_params["api_key"] = NO_KEY  # F2: LiteLLM must never pick an instance key from the environment
        if api_base:
            litellm_params["api_base"] = api_base

        model_list.append({
            "model_name": "agentos-default",
            "litellm_params": litellm_params,
            # 2.4c: provider identity for AgentOSRouterLLM (attempt records, T-13 local-only filter).
            # OmniRoute relays to hosted models, so it is never "local" even on 127.0.0.1.
            "model_info": {
                "provider": p["name"],
                "display_name": p.get("display_name"),
                "api_key_env": p.get("api_key_env"),
                "local": ("local" in p.get("tags", [])) or (p.get("api_key_env") is None and not p.get("hosted_relay", False)),
                "provider_type": p.get("provider_type"),
                "supports_tools": p.get("supports_tools"),
            },
        })

    # Initialize and return Router
    return Router(model_list=model_list)
