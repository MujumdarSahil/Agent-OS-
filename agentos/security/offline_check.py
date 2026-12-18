"""Startup self-check for true offline mode (Milestone 4.4)."""

from __future__ import annotations

import logging
from typing import Any, Dict

from agentos.storage.system_settings import get_trusted_private_hosts, is_offline_mode
from agentos.integrations.llm.local_verification import verify_local_endpoint

logger = logging.getLogger(__name__)


def run_offline_startup_self_check() -> Dict[str, Any]:
    """Inspect and report subsystems disabled due to offline mode."""
    offline = is_offline_mode()
    if not offline:
        return {"offline_mode": False}

    disabled_subsystems = [
        "cloud_llm_providers",
        "public_http_egress",
        "public_mcp_servers",
        "public_notifications",
        "public_telemetry_export",
        "wasm_sandbox_download",
    ]

    from agentos.integrations.llm.provider_registry import PROVIDER_REGISTRY

    trusted = get_trusted_private_hosts()
    local_providers: list[str] = []
    disabled_providers: list[str] = []

    for p in PROVIDER_REGISTRY:
        pname = p["name"]
        api_base = p.get("api_base")
        is_loc, _ = verify_local_endpoint(api_base, trusted_private_hosts=trusted)
        if is_loc or pname.startswith("ollama"):
            local_providers.append(pname)
        else:
            disabled_providers.append(pname)

    logger.info("=== AGENTOS OFFLINE MODE STARTUP SELF-CHECK ===")
    logger.info("Offline mode: ENABLED (no internet connections permitted)")
    logger.info("Disabled subsystems: %s", ", ".join(disabled_subsystems))
    logger.info("Disabled cloud LLM providers: %d providers", len(disabled_providers))
    logger.info("Permitted local LLM providers: %s", ", ".join(local_providers) or "none configured")
    logger.info("Public HTTP egress (http_request, fetch_url): RESTRICTED to loopback / allowlisted private hosts")
    logger.info("Public MCP servers: RESTRICTED to stdio and loopback / allowlisted private hosts")
    logger.info("Public Notifications: RESTRICTED to loopback / allowlisted private hosts (public Slack/SMTP refused)")
    logger.info("WASM sandbox download: DISABLED")
    logger.info("================================================")

    return {
        "offline_mode": True,
        "disabled_subsystems": disabled_subsystems,
        "disabled_features": disabled_subsystems,
        "disabled_providers_count": len(disabled_providers),
        "permitted_local_providers": local_providers,
        "trusted_private_hosts": trusted,
    }
