"""
System-wide settings (Milestone 4.4):
- offline_mode (takes effect on restart, or AGENTOS_OFFLINE=1)
- confidential_local_only (data residency option: CONFIDENTIAL data to local models only)
- share_provider_keys (F2: other workspaces may use the default workspace's / environment provider keys; default off)
- trusted_private_hosts (admin-approved private network hosts for local models)
"""

from __future__ import annotations

import os
import threading
from typing import Optional
from pydantic import BaseModel, Field

_lock = threading.Lock()


class SystemSettings(BaseModel):
    offline_mode: bool = False
    confidential_local_only: bool = False
    share_provider_keys: bool = False
    trusted_private_hosts: list[str] = Field(default_factory=list)


_system_settings_cache = SystemSettings()


def get_system_settings_cache() -> SystemSettings:
    with _lock:
        return _system_settings_cache.model_copy()


def set_system_settings_cache(settings: SystemSettings) -> None:
    global _system_settings_cache
    with _lock:
        _system_settings_cache = settings.model_copy()


def is_offline_mode() -> bool:
    """Return True if AGENTOS_OFFLINE=1 or system settings offline_mode is True."""
    if os.environ.get("AGENTOS_OFFLINE") == "1":
        return True
    with _lock:
        return _system_settings_cache.offline_mode


def is_confidential_local_only() -> bool:
    """Return True if admin enabled data residency: CONFIDENTIAL data to local models only."""
    if os.environ.get("AGENTOS_CONFIDENTIAL_LOCAL_ONLY") == "1":
        return True
    with _lock:
        return _system_settings_cache.confidential_local_only


def get_trusted_private_hosts() -> list[str]:
    """Return the admin-trusted private hostnames/CIDRs for local model servers."""
    with _lock:
        return list(_system_settings_cache.trusted_private_hosts)
