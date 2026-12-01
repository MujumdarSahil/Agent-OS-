"""5.1 token storage: tokens live ONLY in the vault (AES-256-GCM envelope under the master key).

Vault names use the reserved ``oauth.`` prefix. Flows can resolve vault secrets by name (http_request
``{"vault": NAME}`` headers, provider key lookups), so every flow-side resolver refuses reserved names
(``flow_secret_resolver``) and the vault API refuses to read, write or delete them: an OAuth token can only be used by
the AgentOS transports that need it, never copied into a request by a flow author.
"""

from __future__ import annotations

import inspect
import json
from dataclasses import dataclass
from typing import Any, Callable, Optional

from agentos.storage.models import entity_key

RESERVED_PREFIX = "oauth."


class ReservedSecretName(PermissionError):
    """A flow or the vault API tried to use a reserved OAuth vault entry."""


def is_reserved_secret_name(name: Any) -> bool:
    return isinstance(name, str) and entity_key(name).startswith(RESERVED_PREFIX)


def wrap_secret(value: str) -> str:
    """The vault keeps a plaintext display hint (first 3 + last 4 characters) of every entry. OAuth values are
    stored JSON-wrapped with a fixed trailing field, so the hint holds only JSON punctuation, never a fragment of a
    client secret, verifier or token."""
    return json.dumps({"secret": value, "kind": "oauth"})


def unwrap_secret(stored: str) -> str:
    return str(json.loads(stored)["secret"])


def conn_tokens_name(conn_id: str) -> str:
    return f"oauth.conn.{conn_id}.tokens"


def app_secret_name(app_id: str) -> str:
    return f"oauth.app.{app_id}.client_secret"


def pending_verifier_name(state_hash: str) -> str:
    return f"oauth.pending.{state_hash[:32]}"


@dataclass
class TokenSet:
    access_token: str
    refresh_token: Optional[str] = None
    expires_at: Optional[float] = None
    generation: int = 0

    def __repr__(self) -> str:  # never print token material
        return f"TokenSet(expires_at={self.expires_at}, generation={self.generation}, refresh={self.refresh_token is not None})"

    __str__ = __repr__

    def dumps(self) -> str:
        # fixed leading/trailing keys: the vault's display hint (first 3 / last 4 chars) never covers a token
        return json.dumps({"kind": "oauth_tokens", "access_token": self.access_token,
                           "refresh_token": self.refresh_token, "expires_at": self.expires_at,
                           "generation": self.generation, "end": "oauth"})

    @classmethod
    def loads(cls, raw: str) -> "TokenSet":
        d = json.loads(raw)
        return cls(access_token=d["access_token"], refresh_token=d.get("refresh_token"),
                   expires_at=d.get("expires_at"), generation=int(d.get("generation") or 0))


class TokenVault:
    """Read/write one connection's tokens as ONE vault entry (rotated refresh + access written atomically)."""

    def __init__(self, vault: Any) -> None:
        self.vault = vault

    async def get(self, conn_id: str) -> Optional[TokenSet]:
        try:
            return TokenSet.loads(await self.vault.reveal(conn_tokens_name(conn_id)))
        except Exception:
            return None

    async def put(self, conn_id: str, tokens: TokenSet) -> None:
        await self.vault.put(conn_tokens_name(conn_id), tokens.dumps(), provider="oauth")

    async def delete(self, conn_id: str) -> bool:
        try:
            return bool(await self.vault.delete(conn_tokens_name(conn_id)))
        except Exception:
            return False


def flow_secret_resolver(resolve: Optional[Callable[[str], Any]]) -> Optional[Callable[[str], Any]]:
    """Wrap the engine's vault resolver: reserved OAuth entries are refused for flows (fail closed)."""
    if resolve is None:
        return None

    async def _resolve(name: str) -> Any:
        if is_reserved_secret_name(name):
            raise ReservedSecretName(f"vault entry {name!r} is reserved for AgentOS OAuth connections")
        res = resolve(name)
        return await res if inspect.isawaitable(res) else res

    return _resolve
