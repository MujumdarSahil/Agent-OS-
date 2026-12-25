"""
Provider Registry - Configured LLM providers and availability checks

Phase 4 additions:
  - OpenRouter (aggregator — access to 100+ models via one key)
  - Together AI (GPU cloud — fast open-weight models)
  - Fireworks AI (GPU cloud — fast open-weight models)
  - DeepSeek (Chinese AI lab — strong coding/reasoning models)
  - Additional Groq models (gemma2, llama3.1 instant)
  
All entries follow the exact same schema as Phase 1-3 entries:
  litellm_model, api_key_env, api_base_env, priority, tags
No special casing added to router_factory.py — adding a provider is a data change only.

Provider model names verified against current docs (June 2026).
LiteLLM prefixes: openrouter/, together_ai/, fireworks_ai/, deepseek/, groq/
"""

from typing import List, Dict, Any, Optional
import os
import logging

logger = logging.getLogger(__name__)

from agentos.exceptions import AgentOSLLMError


PROVIDER_REGISTRY: List[Dict[str, Any]] = [
    # -------------------------------------------------------------------------
    # Tier 1: Premium paid providers (lowest priority number = first in fallback)
    # -------------------------------------------------------------------------
    {
        "name": "openai_gpt4o",
        "display_name": "GPT-4o",
        "litellm_model": "openai/gpt-4o",
        "api_key_env": "OPENAI_API_KEY",
        "api_base_env": None,
        "priority": 10,
        "tags": ["paid", "fast", "openai"]
    },
    {
        "name": "anthropic_claude_sonnet",
        "display_name": "Claude Sonnet",
        "litellm_model": "anthropic/claude-3-5-sonnet-20241022",
        "api_key_env": "ANTHROPIC_API_KEY",
        "api_base_env": None,
        "priority": 15,
        "tags": ["paid", "fast", "anthropic"]
    },
    {
        "name": "openai_gpt4o_mini",
        "display_name": "GPT-4o Mini",
        "litellm_model": "openai/gpt-4o-mini",
        "api_key_env": "OPENAI_API_KEY",
        "api_base_env": None,
        "priority": 20,
        "tags": ["paid", "fast", "openai"]
    },
    # Phase 4: OpenRouter — access to 100+ models via single key
    # Docs: https://openrouter.ai/docs  LiteLLM prefix: openrouter/
    {
        "name": "openrouter_claude_sonnet",
        "display_name": "Claude Sonnet (OpenRouter)",
        # 2.4c: anthropic/claude-3.5-sonnet is no longer listed by OpenRouter (checked 2026-11-17).
        "litellm_model": "openrouter/anthropic/claude-sonnet-5.5",
        "api_key_env": "OPENROUTER_API_KEY",
        "api_base_env": None,
        "priority": 22,
        "tags": ["paid", "fast", "openrouter"]
    },
    {
        "name": "openrouter_gpt4o",
        "display_name": "GPT-4o (OpenRouter)",
        "litellm_model": "openrouter/openai/gpt-4o",
        "api_key_env": "OPENROUTER_API_KEY",
        "api_base_env": None,
        "priority": 23,
        "tags": ["paid", "fast", "openrouter"]
    },
    {
        "name": "gemini_flash",
        "display_name": "Gemini 2.0 Flash",
        "litellm_model": "gemini/gemini-2.0-flash",
        "api_key_env": "GEMINI_API_KEY",
        "api_base_env": None,
        # 2.4c: LIVE run returned NotFoundError for this id (raw/2.4c-live.txt). The replacement id is
        # not verified here, so it is off unless the fallback policy enables it.
        "default_enabled": False,
        "priority": 30,
        "tags": ["paid", "fast", "gemini"]
    },
    # Phase 4: DeepSeek — strong coding/reasoning at competitive pricing
    # Docs: https://platform.deepseek.com/  LiteLLM prefix: deepseek/
    # 2.4c: deepseek-chat is gone from DeepSeek's model list; the owner chose deepseek-flash from the
    # provider's own list. Paid -> disabled by default.
    {
        "name": "deepseek_v4_flash",
        "display_name": "DeepSeek Flash",
        "litellm_model": "deepseek/deepseek-flash",
        "api_key_env": "DEEPSEEK_API_KEY",
        "api_base_env": None,
        "priority": 33,
        "tags": ["paid", "fast", "deepseek"]
    },
    # -------------------------------------------------------------------------
    # Tier 2: Fast/cheap open-weight cloud providers
    # -------------------------------------------------------------------------
    # 2.4c: Groq models chosen by the owner from Groq's model page and the live model list.
    {
        "name": "groq_gpt_oss_20b",
        "display_name": "GPT-OSS 20B (Groq)",
        "litellm_model": "groq/openai/gpt-oss-20b",
        "api_key_env": "GROQ_API_KEY",
        "api_base_env": None,
        "priority": 38,
        "tags": ["fast", "groq", "tools"]
    },
    {
        "name": "groq_qwen3_8_27b",
        "display_name": "Qwen 3.8 27B (Groq)",
        "litellm_model": "groq/qwen/qwen3.8-27b",
        "api_key_env": "GROQ_API_KEY",
        "api_base_env": None,
        "priority": 39,
        "tags": ["groq"]
    },
    {
        "name": "groq_gpt_oss_120b",
        "display_name": "GPT-OSS 120B (Groq)",
        "litellm_model": "groq/openai/gpt-oss-120b",
        "api_key_env": "GROQ_API_KEY",
        "api_base_env": None,
        "priority": 39,
        "tags": ["groq", "heavy"]
    },
    # Deprecated Groq models (Groq docs; live calls return model_not_found). Kept as disabled aliases
    # because the UI and recorded cassettes reference these names. qwen/qwen3-32b is not verified on
    # Groq's current list here, so it is disabled too.
    {
        "name": "groq_llama3_3",
        "display_name": "Llama 3.3 70B",
        "litellm_model": "groq/llama-3.3-70b-versatile",
        "api_key_env": "GROQ_API_KEY",
        "api_base_env": None,
        "priority": 40,
        "tags": ["paid", "fast", "groq"]
    },
    {
        "name": "groq_llama3_1_instant",
        "display_name": "Llama 3.1 Instant",
        "litellm_model": "groq/llama-3.1-8b-instant",
        "api_key_env": "GROQ_API_KEY",
        "api_base_env": None,
        "priority": 42,
        "tags": ["paid", "fast", "groq"]
    },
    {
        "name": "groq_qwen3_32b",
        "display_name": "Qwen 3 32B",
        "litellm_model": "groq/qwen/qwen3-32b",
        "api_key_env": "GROQ_API_KEY",
        "api_base_env": None,
        "priority": 44,
        "tags": ["paid", "fast", "groq"]
    },
    # Phase 4: Together AI — GPU cloud with wide open-weight model selection
    # Docs: https://together.ai/  LiteLLM prefix: together_ai/
    # Env var: TOGETHERAI_API_KEY (LiteLLM's convention)
    {
        "name": "together_llama3_3_70b",
        "display_name": "Meta Llama 3.3",
        "litellm_model": "together_ai/meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "api_key_env": "TOGETHERAI_API_KEY",
        "api_base_env": None,
        "priority": 46,
        "tags": ["paid", "fast", "together"]
    },
    {
        "name": "together_qwen2_5_72b",
        "display_name": "Qwen 2.5 72B",
        "litellm_model": "together_ai/Qwen/Qwen2.5-72B-Instruct-Turbo",
        "api_key_env": "TOGETHERAI_API_KEY",
        "api_base_env": None,
        "priority": 48,
        "tags": ["paid", "fast", "together"]
    },
    # Phase 4: Fireworks AI — GPU cloud, very fast inference
    # Docs: https://fireworks.ai/  LiteLLM prefix: fireworks_ai/
    # Model format: fireworks_ai/accounts/fireworks/models/<model-id>
    {
        "name": "fireworks_llama3_1_70b",
        "display_name": "Llama 3.1 70B",
        "litellm_model": "fireworks_ai/accounts/fireworks/models/llama-v3p1-70b-instruct",
        "api_key_env": "FIREWORKS_AI_API_KEY",
        "api_base_env": None,
        "priority": 50,
        "tags": ["paid", "fast", "fireworks"]
    },
    {
        "name": "fireworks_qwen2_5_72b",
        "display_name": "Qwen 2.5 72B",
        "litellm_model": "fireworks_ai/accounts/fireworks/models/qwen2p5-72b-instruct",
        "api_key_env": "FIREWORKS_AI_API_KEY",
        "api_base_env": None,
        "priority": 52,
        "tags": ["paid", "fast", "fireworks"]
    },
    # Phase 2: Zhipu AI / Z.ai international API platform (https://docs.z.ai/)
    # LiteLLM routes zai/ prefix to https://api.z.ai/api/paas/v4
    # Requires ZAI_API_KEY in environment or credentials vault.
    {
        "name": "zai_glm_5_3",
        "display_name": "GLM-5.3 (Z.ai)",
        "litellm_model": "zai/glm-5.3",
        "api_key_env": "ZAI_API_KEY",
        "api_base_env": None,
        "priority": 54,
        "tags": ["paid", "zai", "flagship"]
    },
    # Phase 4: OpenRouter free tier — great for "no API key" accessibility
    # Free models are rate-limited but require only an OpenRouter key.
    # NOTE: meta-llama/llama-3.1-8b-instruct:free was retired; mistral-7b-instruct:free is active (verified Jun 2026).
    {
        "name": "openrouter_mistral_7b_free",
        "display_name": "Mistral 7B Free (OpenRouter)",
        "litellm_model": "openrouter/mistralai/mistral-7b-instruct:free",
        "api_key_env": "OPENROUTER_API_KEY",
        "api_base_env": None,
        # 2.4c: no longer listed by OpenRouter (checked 2026-11-17) -> off unless the fallback policy enables it.
        "default_enabled": False,
        "priority": 70,
        "tags": ["free-tier", "openrouter"]
    },
    # Free endpoint context window is 262,144 tokens, NOT the model's full 1M — do not assume long-context tasks will fit.
    # Poolside's free-tier terms state inputs/outputs may be used for training. Flag this in user-facing docs, not just code comments, so users routing proprietary code through it are actually informed, not just covered by a buried comment.
    {
        "name": "openrouter_laguna_s_2_1_free",
        "display_name": "Laguna S 2.1 Free (OpenRouter)",
        "litellm_model": "openrouter/poolside/laguna-s-2.1:free",
        "api_key_env": "OPENROUTER_API_KEY",
        "api_base_env": None,
        # 2.4c: no longer listed by OpenRouter (checked 2026-11-17) -> off unless the fallback policy enables it.
        "default_enabled": False,
        "priority": 72,
        "tags": ["free-tier", "openrouter"]
    },
    # Zhipu AI / Z.ai free tier flash model via international API (https://docs.z.ai/).
    # Requires ZAI_API_KEY in environment or credentials vault.
    {
        "name": "zai_glm_4_7_flash",
        "display_name": "GLM-4.7 Flash (Z.ai Free)",
        "litellm_model": "zai/glm-4.7-flash",
        "api_key_env": "ZAI_API_KEY",
        "api_base_env": None,
        "priority": 71,
        "tags": ["free-tier", "zai", "fast"]
    },
    # OpenRouter free tier for Zhipu AI GLM-5.2.
    # Free endpoint subject to daily rate limits; prompts may be logged or used for training
    # by upstream providers. Do NOT send secret-labelled data or sensitive internal information.
    {
        "name": "openrouter_glm_5_2_free",
        "display_name": "GLM-5.2 Free (OpenRouter)",
        "litellm_model": "openrouter/z-ai/glm-5.2:free",
        "api_key_env": "OPENROUTER_API_KEY",
        "api_base_env": None,
        # 2.4c: the :free variant is no longer listed by OpenRouter (checked 2026-11-17; only paid
        # z-ai/glm-5.2 remains). Off unless the fallback policy enables it.
        "default_enabled": False,
        "priority": 73,
        "tags": ["free-tier", "openrouter"]
    },
    {
        "name": "openrouter_gemma_4_31b_free",
        "display_name": "Gemma 4 31B Free (OpenRouter)",
        "litellm_model": "openrouter/google/gemma-4-31b-it:free",
        "api_key_env": "OPENROUTER_API_KEY",
        "api_base_env": None,
        "priority": 74,
        "tags": ["free-tier", "openrouter", "vision"]
    },
    {
        "name": "openrouter_nemotron_3_nano_omni_free",
        "display_name": "Nemotron-3 Nano Omni Free (OpenRouter)",
        "litellm_model": "openrouter/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
        "api_key_env": "OPENROUTER_API_KEY",
        "api_base_env": None,
        "priority": 75,
        "tags": ["free-tier", "openrouter", "vision"]
    },
    # Hugging Face Inference API (discovery-first, serverless endpoints via LiteLLM).
    # Does NOT perform local model download or self-hosted serving.
    # Requires a valid HUGGINGFACE_API_KEY (or HF_TOKEN) in environment.
    {
        "name": "huggingface_llama3_2_1b",
        "display_name": "Hugging Face · Llama 3.2 1B",
        "litellm_model": "huggingface/meta-llama/Llama-3.2-1B-Instruct",
        "api_key_env": "HUGGINGFACE_API_KEY",
        "api_base_env": None,
        "priority": 75,
        "tags": ["free-tier", "huggingface"]
    },
    # -------------------------------------------------------------------------
    # Tier 3: Custom OpenAI-compatible endpoint
    # -------------------------------------------------------------------------
    {
        "name": "openai_compatible",
        "display_name": "Custom OpenAI-Compatible",
        "litellm_model": "openai/custom-model",
        "api_key_env": "OPENAI_COMPATIBLE_API_KEY",
        "api_base_env": "OPENAI_COMPATIBLE_BASE_URL",
        "priority": 80,
        "tags": ["open-weight"]
    },
    # -------------------------------------------------------------------------
    # Tier 4: Local Ollama (free, zero cost, zero API key required)
    # -------------------------------------------------------------------------
    {
        "name": "ollama_qwen",
        "display_name": "Ollama · Qwen 2.5 Coder",
        "litellm_model": "ollama/qwen2.5-coder",
        "api_key_env": None,
        "api_base_env": "OLLAMA_BASE_URL",
        "priority": 100,
        "tags": ["free", "local"]
    },
    {
        "name": "ollama_llama",
        "display_name": "Ollama · Llama 3.2",
        "litellm_model": "ollama/llama3.2",
        "api_key_env": None,
        "api_base_env": "OLLAMA_BASE_URL",
        "priority": 110,
        "tags": ["free", "local"]
    },
]

# 2.4c: OmniRoute gateway (UNVERIFIED). OpenAI-compatible; base URL from AGENTOS_OMNIROUTE_BASE_URL
# (default http://127.0.0.1:20128/v1), model from AGENTOS_OMNIROUTE_MODEL, key OMNIROUTE_API_KEY (vault
# or env). It relays to hosted models, so it never counts as a local provider (THREAT_MODEL T-13).
# Run it on 127.0.0.1 with REQUIRE_API_KEY=true; upstream terms may forbid relaying; its request
# logging can capture prompts.
PROVIDER_REGISTRY.append({
    "name": "omniroute",
    "display_name": "OmniRoute gateway (UNVERIFIED)",
    "litellm_model": "openai/auto",
    "api_key_env": "OMNIROUTE_API_KEY",
    "api_base_env": "AGENTOS_OMNIROUTE_BASE_URL",
    "priority": 90,
    "hosted_relay": True,
    "tags": ["unverified", "openai-compatible", "gateway"],
})

# 2.4c owner decision: default fallback order for a fresh workspace. Every other entry is disabled
# by default (enable it on the Fallback page). A user-saved fallback policy overrides both the order
# and the enabled flags.
DEFAULT_FREE_ORDER = [
    "groq_gpt_oss_20b",
    "zai_glm_4_7_flash",
    "openrouter_gemma_4_31b_free",
    "openrouter_nemotron_3_nano_omni_free",
    "groq_qwen3_8_27b",
]
# Deprecated per Groq's docs (live calls return model_not_found); kept as disabled aliases.
DEPRECATED_MODEL_IDS = {"groq_llama3_3", "groq_llama3_1_instant"}
# Bring-your-own endpoints are not catalogue picks: each is used only when the user configures it
# (its own key / local service), as before. They keep their previous behaviour (pending owner confirmation).
SELF_HOSTED = {"openai_compatible", "omniroute", "ollama_qwen", "ollama_llama"}

# 4.5: embedding providers for knowledge bases (agentos/integrations/knowledge/embeddings.py). Same local rules as chat models:
# a provider counts as local only when its base URL passes verify_local_endpoint at call time. "mock" is available
# only in MOCK mode (AGENTOS_MOCK_LLM=1): deterministic, in process, no network.
EMBEDDING_REGISTRY: List[Dict[str, Any]] = [
    {"name": "ollama_nomic_embed", "display_name": "nomic-embed-text (Ollama, local)", "type": "ollama",
     "model": "nomic-embed-text", "base_url_env": "OLLAMA_BASE_URL", "default_base_url": "http://127.0.0.1:11434"},
    {"name": "ollama_all_minilm", "display_name": "all-minilm (Ollama, local)", "type": "ollama",
     "model": "all-minilm", "base_url_env": "OLLAMA_BASE_URL", "default_base_url": "http://127.0.0.1:11434"},
    {"name": "lmstudio_embed", "display_name": "nomic-embed-text v1.5 (LM Studio, local)", "type": "local_openai",
     "model": "text-embedding-nomic-embed-text-v1.5", "base_url_env": "LMSTUDIO_BASE_URL",
     "default_base_url": "http://127.0.0.1:1234/v1"},
    {"name": "openai_text_embedding_3_small", "display_name": "text-embedding-3-small (OpenAI, cloud)",
     "type": "cloud", "litellm_model": "openai/text-embedding-3-small", "api_key_env": "OPENAI_API_KEY"},
    {"name": "mock_embedding", "display_name": "Mock embedding (MOCK mode only)", "type": "mock",
     "model": "mock/embedding"},
]

def resolve_provider_base_url(prov_or_record: Any) -> Optional[str]:
    """Resolve a provider's base URL:
    - Environment variable value if api_base_env is set and non-empty in os.environ.
    - Explicit api_base if configured on the record.
    - Default http://localhost:11434 for Ollama (starts with 'ollama' or provider_type='ollama').
    - Default http://127.0.0.1:20128/v1 for OmniRoute gateway.
    - Otherwise None.
    """
    if isinstance(prov_or_record, dict):
        name = prov_or_record.get("name") or prov_or_record.get("provider") or ""
        ptype = prov_or_record.get("provider_type")
        env_var = prov_or_record.get("api_base_env")
        explicit = prov_or_record.get("api_base")
        model = prov_or_record.get("model") or prov_or_record.get("litellm_model") or ""
    else:
        name = getattr(prov_or_record, "name", "") or getattr(prov_or_record, "provider", "") or ""
        ptype = getattr(prov_or_record, "provider_type", None)
        env_var = getattr(prov_or_record, "api_base_env", None)
        explicit = getattr(prov_or_record, "api_base", None)
        model = getattr(prov_or_record, "model", "") or getattr(prov_or_record, "litellm_model", "") or ""

    if env_var:
        val = os.environ.get(env_var, "").strip()
        if val:
            return val

    if explicit and str(explicit).strip():
        return str(explicit).strip()

    if name.startswith("ollama") or ptype == "ollama" or str(model).startswith("ollama/"):
        return os.environ.get("OLLAMA_BASE_URL", "").strip() or "http://localhost:11434"

    if name == "omniroute":
        return os.environ.get("AGENTOS_OMNIROUTE_BASE_URL", "").strip() or "http://127.0.0.1:20128/v1"

    return None


for _i, _name in enumerate(DEFAULT_FREE_ORDER, start=1):
    _prov = next(p for p in PROVIDER_REGISTRY if p["name"] == _name)
    _prov["priority"] = _i
    _prov["default_enabled"] = True
for _prov in PROVIDER_REGISTRY:
    if _prov["name"] not in DEFAULT_FREE_ORDER and _prov["name"] not in SELF_HOSTED:
        _prov["default_enabled"] = False
    if _prov["name"] in DEPRECATED_MODEL_IDS:
        _prov["deprecated"] = True


async def export_vault_provider_keys(vault: Any) -> List[str]:
    """Load vault secrets named like a provider key variable (e.g. GROQ_API_KEY) into this process's
    environment (in memory only, never written). Vault values take precedence over env ("vault first").
    Returns the variable names loaded (never the values).

    For single-workspace scripts only. The server and the worker do NOT use it (F2, 2026-12-25): the environment is
    shared by every workspace; they pass ``provider_keys.provider_key`` with each call."""
    wanted = {p["api_key_env"] for p in PROVIDER_REGISTRY if p.get("api_key_env")}
    loaded: List[str] = []
    for info in await vault.list():
        name = getattr(info, "name", None)
        if name in wanted:
            try:
                os.environ[name] = (await vault.reveal(name)).strip()
                loaded.append(name)
            except Exception:
                continue
    return sorted(loaded)


def enabled_model_ids(policy_configs: Any = None) -> set:
    """Model identifiers a flow node may select (2.3 per-node model choice).

    A provider counts as enabled when it is available (key configured or local) - or every registry
    provider in MOCK mode (AGENTOS_MOCK_LLM=1) - and it is not disabled in the fallback policy.
    Both the provider name and its LiteLLM model string are accepted.
    """
    disabled = {
        c.get("name")
        for c in (policy_configs or [])
        if isinstance(c, dict) and c.get("enabled", True) is False
    }
    providers = PROVIDER_REGISTRY if os.environ.get("AGENTOS_MOCK_LLM") == "1" else get_available_providers()
    ids: set = set()
    for prov in providers:
        if prov["name"] in disabled:
            continue
        ids.add(prov["name"])
        ids.add(prov["litellm_model"])
    return ids


def get_available_providers() -> List[Dict[str, Any]]:
    """
    Returns a list of LLM providers the current workspace has a key for (see provider_keys).
    For Ollama/local providers (where api_key_env is None), they are considered
    available by default and checked for runtime connectivity.
    """
    from agentos.integrations.llm.provider_keys import provider_key

    available = []
    for prov in PROVIDER_REGISTRY:
        if prov.get("default_enabled", True) is False:
            continue  # outdated model id: only an explicit fallback-policy entry re-enables it (router_factory)
        if prov["api_key_env"] is None:
            # Always considered available structurally; connectivity check is done in router_factory
            available.append(prov)
        else:
            if provider_key(prov["api_key_env"]):
                prov_copy = prov.copy()
                # For generic openai_compatible, customize name from env if present
                if prov["name"] == "openai_compatible":
                    custom_model = os.environ.get("OPENAI_COMPATIBLE_MODEL_NAME", "").strip()
                    if custom_model:
                        prov_copy["litellm_model"] = f"openai/{custom_model}"
                available.append(prov_copy)
    available.sort(key=lambda x: x["priority"])
    return available


def is_any_provider_configured() -> bool:
    """
    Returns True if at least one provider in PROVIDER_REGISTRY has its required API key
    available to the current workspace, or if local Ollama server is reachable.
    """
    from agentos.integrations.llm.provider_keys import provider_key

    for prov in PROVIDER_REGISTRY:
        key_env = prov.get("api_key_env")
        if key_env and provider_key(key_env):
            return True
    try:
        from agentos.integrations.llm.router_factory import check_ollama_reachable
        if check_ollama_reachable():
            return True
    except Exception as e:
        logger.debug(f"Error checking Ollama reachability: {e}")
    return False


def model_supports_tools(model_id_or_name: str) -> bool:
    """
    Check if a model (by registry provider name, custom name, or litellm_model string)
    supports function / tool calling.
    """
    if not model_id_or_name:
        return False
    name = model_id_or_name.strip().lower()

    # 1. Check in-memory fallback policy cache for custom local/remote providers
    from agentos.integrations.llm.router_factory import get_fallback_policy_cache
    cache = get_fallback_policy_cache()
    if cache:
        for item in cache:
            iname = item.get("name", "").lower()
            imodel = (item.get("litellm_model") or "").lower()
            if name in (iname, imodel):
                if item.get("supports_tools") is not None:
                    return bool(item.get("supports_tools"))
                if "tools" in item.get("tags", []):
                    return True

    # 2. Check PROVIDER_REGISTRY
    prov = next((p for p in PROVIDER_REGISTRY if p["name"].lower() == name or p["litellm_model"].lower() == name), None)
    if prov:
        if "tools" in prov.get("tags", []):
            return True
        # Default providers with known tool support
        if any(prov["name"].startswith(prefix) for prefix in ("openai_", "anthropic_", "gemini_", "deepseek_", "groq_")):
            return True
        if prov["name"] in ("ollama_qwen", "ollama_llama"):
            return True

    # 3. Model name heuristics
    tool_keywords = ("gpt-4", "gpt-3.5", "claude", "gemini", "llama3.1", "llama-3.1", "llama3.2", "llama-3.2",
                     "qwen2.5", "qwen-2.5", "mistral", "mixtral", "command-r", "firefunction", "hermes-3")
    if any(kw in name for kw in tool_keywords):
        return True

    return False

