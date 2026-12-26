"""5.1 OAuth records (docs/evidence/5.1.md D1). No record here ever holds a token, code, verifier or client secret:
those live only in the vault (agentos.integrations.oauth.tokens)."""

from __future__ import annotations

import re
import time
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator

PROVIDERS = ("google", "slack", "microsoft", "github", "generic")
Provider = Literal["google", "slack", "microsoft", "github", "generic"]
Status = Literal["active", "insufficient_scopes", "needs_reauth", "revoked"]
Purpose = Literal["send", "read", "send+read", "api", "identity"]  # 5.2: identity = Sign in with Slack (no token kept)

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
CONN_ID_RE = re.compile(r"^conn_[a-f0-9]{16}$")
SCOPE_RE = re.compile(r"^[A-Za-z0-9_.:/\-]{1,200}$")
TENANT_RE = re.compile(r"^[A-Za-z0-9.\-]{1,100}$")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _scopes(v: list[str]) -> list[str]:
    out: list[str] = []
    for s in v:
        s = str(s).strip()
        if not SCOPE_RE.fullmatch(s):
            raise ValueError("scopes must be plain scope names")
        if s not in out:
            out.append(s)
    return out


class CustomEndpoints(BaseModel):
    """Generic OAuth2 provider (Part B, admin only): https URLs, checked by net_guard when used."""

    authorize_url: str = Field(max_length=500)
    token_url: str = Field(max_length=500)
    revoke_url: Optional[str] = Field(default=None, max_length=500)
    userinfo_url: Optional[str] = Field(default=None, max_length=500)

    @field_validator("authorize_url", "token_url", "revoke_url", "userinfo_url")
    @classmethod
    def _https(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        if CTRL_RE.search(v) or not v.startswith("https://"):
            raise ValueError("generic provider URLs must be https://")
        return v


class OAuthApp(BaseModel):
    """A provider app the admin registered (their own client id); the client secret is a vault NAME."""

    id: str
    provider: Provider
    display_name: str = Field(default="", max_length=80)
    client_id: str = Field(min_length=1, max_length=300)
    client_secret_ref: Optional[str] = Field(default=None, max_length=120)
    tenant: Optional[str] = None  # Microsoft: tenant id or domain; "common" only if the admin picks it explicitly
    github_scope: Literal["public_repo", "repo"] = "public_repo"
    custom: Optional[CustomEndpoints] = None
    custom_scopes: list[str] = Field(default_factory=list, max_length=20)
    created_by: str = ""
    created_at: float = Field(default_factory=time.time)

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not ID_RE.fullmatch(v):
            raise ValueError("id must be 1-40 characters: lowercase letters, digits, '-' or '_'")
        return v

    @field_validator("client_id", "display_name")
    @classmethod
    def _plain(cls, v: str) -> str:
        if CTRL_RE.search(v):
            raise ValueError("control characters are not allowed")
        return v.strip()

    @field_validator("tenant")
    @classmethod
    def _tenant(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not TENANT_RE.fullmatch(v):
            raise ValueError("tenant must be a tenant id or domain")
        return v

    @field_validator("custom_scopes")
    @classmethod
    def _cs(cls, v: list[str]) -> list[str]:
        return _scopes(v)

    def public(self) -> dict[str, Any]:
        d = self.model_dump(exclude={"client_secret_ref"})
        d["client_secret_set"] = bool(self.client_secret_ref)
        return d


class OAuthConnection(BaseModel):
    id: str
    app_id: str
    provider: Provider
    name: str = Field(max_length=80)
    purpose: Purpose
    account: str = Field(default="", max_length=200)
    requested_scopes: list[str] = Field(default_factory=list)
    granted_scopes: list[str] = Field(default_factory=list)
    status: Status = "active"
    confidentiality: Literal["public", "internal", "confidential", "secret"] = "confidential"
    created_by: str = ""
    shared_with: list[str] = Field(default_factory=list, max_length=100)
    created_at: float = Field(default_factory=time.time)
    last_used_at: Optional[float] = None
    expires_at: Optional[float] = None
    token_generation: int = 0
    status_reason: str = ""

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not CONN_ID_RE.fullmatch(v):
            raise ValueError("bad connection id")
        return v

    @field_validator("name", "account")
    @classmethod
    def _plain(cls, v: str) -> str:
        if CTRL_RE.search(v):
            raise ValueError("control characters are not allowed")
        return v.strip()

    @field_validator("requested_scopes", "granted_scopes")
    @classmethod
    def _sc(cls, v: list[str]) -> list[str]:
        return _scopes(v)

    @property
    def usable(self) -> bool:
        return self.status == "active"

    def can_use(self, username: Optional[str], role: Optional[str]) -> bool:
        """D6/D11: the creator, a user an admin shared it with, or an admin."""
        if role == "admin":
            return True
        return bool(username) and (username == self.created_by or username in self.shared_with)

    def public(self) -> dict[str, Any]:
        d = self.model_dump()
        d["usable"] = self.usable
        return d


class PendingAuth(BaseModel):
    """One authorization in flight. ``id`` = sha256(state); the PKCE verifier is a vault entry, not stored here."""

    id: str
    app_id: str
    connection_id: str
    purpose: Purpose
    name: str
    requested_scopes: list[str]
    binding_hash: str  # sha256 of the HttpOnly binding cookie set on the browser that started the flow
    session_hash: Optional[str] = None  # 3.4 session (when the starter was a logged-in user)
    username: Optional[str] = None
    role: Optional[str] = None
    actor: str = ""
    reauthorize: bool = False
    confidentiality: str = "confidential"
    created_ts: float = Field(default_factory=time.time)
    expires_ts: float


class InboxCursor(BaseModel):
    """Inbox trigger position per (flow, connection): Gmail historyId / Graph delta link (no message content)."""

    id: str
    connection_id: str
    flow_id: str
    cursor: str = ""
    updated_ts: float = Field(default_factory=time.time)
