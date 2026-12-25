"""Provider keys of the CURRENT workspace (security review 2026-12-25, F2).

A provider key is passed with each call (LiteLLM ``api_key``) and never written into the process environment, which
every workspace of the instance shares. ``provider_key(env_name)`` looks, in this order, at

1. the workspace's own vault entry named like the key variable (e.g. ``GROQ_API_KEY``);
2. the process environment / ``.env``: an INSTANCE key, for workspace "default" and the CLI only (owner decision
   2026-12-25);
3. only when the instance admin turned on ``share_provider_keys`` (off by default, audited): the default workspace's
   vault entry, then the process environment.

Otherwise there is no key and the provider must not be called: LiteLLM reads the process environment by itself when it
gets no ``api_key``, so callers refuse (or pass ``NO_KEY``) instead of leaving the argument out.

The per-workspace values live in memory only. ``load_workspace_keys`` fills them (workspace start, vault changes, and
again before a job or request once they are older than ``MAX_AGE_S``, so other processes see a changed key).
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Optional

from agentos.security.workspaces.context import current_workspace_or_none
from agentos.security.workspaces.ids import DEFAULT_WORKSPACE

logger = logging.getLogger(__name__)

NO_KEY = "no-key-required"  # sent to keyless endpoints so LiteLLM never falls back to an environment key
NO_KEY_MESSAGE = "no provider key configured for this workspace"
MAX_AGE_S = 30.0

_lock = threading.Lock()
_keys: dict[str, dict[str, str]] = {}  # workspace -> {key variable: value}
_loaded_at: dict[str, float] = {}


def key_env_names() -> set[str]:
    from agentos.integrations.llm.provider_registry import EMBEDDING_REGISTRY, PROVIDER_REGISTRY

    return {p["api_key_env"] for p in [*PROVIDER_REGISTRY, *EMBEDDING_REGISTRY] if p.get("api_key_env")}


async def load_workspace_keys(vault: Any, workspace: str) -> list[str]:
    """Read ``workspace``'s provider keys from ITS vault. Returns the variable names found, never the values. An
    entry that cannot be decrypted counts as missing."""
    wanted = key_env_names()
    found: dict[str, str] = {}
    for info in await vault.list():
        if info.name in wanted:
            try:
                value = (await vault.reveal(info.name)).strip()
            except Exception as e:
                logger.warning("Workspace %s: provider key %s not readable: %s", workspace, info.name,
                               type(e).__name__)
                continue
            if value:
                found[info.name] = value
    with _lock:
        _keys[workspace] = found
        _loaded_at[workspace] = time.monotonic()
    return sorted(found)


def is_fresh(workspace: str) -> bool:
    with _lock:
        at = _loaded_at.get(workspace)
    return at is not None and time.monotonic() - at < MAX_AGE_S


def reset() -> None:
    """Forget every loaded key (tests, server shutdown)."""
    with _lock:
        _keys.clear()
        _loaded_at.clear()


def sharing_enabled() -> bool:
    from agentos.storage.system_settings import get_system_settings_cache

    return get_system_settings_cache().share_provider_keys


def call_workspace() -> Optional[str]:
    """The workspace whose keys a call made now would use. No workspace bound: "default" in a process that serves no
    workspaces (CLI, scripts, v1 library use); None (no key at all, fail closed) in a server or worker."""
    ws = current_workspace_or_none()
    if ws is not None:
        return ws
    with _lock:
        return None if _keys else DEFAULT_WORKSPACE


def provider_key(env_name: Optional[str], workspace: Optional[str] = None) -> Optional[str]:
    """The key to send for ``env_name`` on behalf of ``workspace`` (default: the current one), or None."""
    if not env_name:
        return None
    ws = workspace or call_workspace()
    if ws is None:
        return None
    with _lock:
        own = _keys.get(ws, {}).get(env_name)
        instance = _keys.get(DEFAULT_WORKSPACE, {}).get(env_name)
    if own:
        return own
    if ws != DEFAULT_WORKSPACE and not sharing_enabled():
        return None
    return instance or os.environ.get(env_name, "").strip() or None
