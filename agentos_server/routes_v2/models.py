"""
Pydantic schemas for the AgentOS /api/v2 REST endpoints.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class SecretInfoResponse(BaseModel):
    name: str
    provider: Optional[str] = None
    hint: str
    key_id: str
    created_at: str
    updated_at: str


class VaultPutRequest(BaseModel):
    name: str = Field(..., min_length=1)
    secret: str = Field(..., min_length=1)
    provider: Optional[str] = None


class V2ProviderStatusResponse(BaseModel):
    name: str
    display_name: str
    litellm_model: str
    priority: int
    tags: List[str]
    api_key_configured: bool
    api_key_env: Optional[str] = None
    api_base_env: Optional[str] = None
    is_local: bool
    # 3.3: admin billing plan ("free" | "paid"; None = default: registry tags / price table)
    billing_plan: Optional[str] = None
    # 4.4 local models & verification
    local_reason: Optional[str] = None
    provider_type: Optional[str] = None
    supports_tools: Optional[bool] = None
    api_base: Optional[str] = None


class ProviderTestRequest(BaseModel):
    provider_name: str
    api_key: Optional[str] = None
    api_base_url: Optional[str] = None


class ProviderTestResult(BaseModel):
    ok: bool
    error_class: Optional[str] = None
    message: Optional[str] = None


class FallbackPolicyItem(BaseModel):
    name: str
    order: int
    enabled: bool = True
    timeout_s: Optional[float] = None
    display_name: Optional[str] = None
    litellm_model: Optional[str] = None


class LocalProviderCreateRequest(BaseModel):
    provider_type: Literal["ollama", "local_openai"]
    name: str = Field(..., min_length=1)
    display_name: Optional[str] = None
    litellm_model: Optional[str] = None
    api_base: str = Field(..., min_length=1)
    supports_tools: bool = False
    order: Optional[int] = None


class DiscoveredModelResponse(BaseModel):
    name: str
    size: Optional[int] = None
    digest: Optional[str] = None
    details: Optional[dict[str, Any]] = None
    supports_tools: bool = False
    suggested_provider_name: str
    litellm_model: str


class SystemSettingsResponse(BaseModel):
    offline_mode: bool
    confidential_local_only: bool
    share_provider_keys: bool = False
    trusted_private_hosts: List[str]


class SystemSettingsUpdateRequest(BaseModel):
    offline_mode: Optional[bool] = None
    confidential_local_only: Optional[bool] = None
    share_provider_keys: Optional[bool] = None
    trusted_private_hosts: Optional[List[str]] = None


class FallbackPolicyUpdateRequest(BaseModel):
    items: List[FallbackPolicyItem]
