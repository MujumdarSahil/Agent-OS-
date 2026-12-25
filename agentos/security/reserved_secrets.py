"""Vault names that AgentOS itself uses (security review 2026-12-25, F1).

A pack must never name one of these in ``required_secrets`` or in a flow: whoever sets such an entry controls Slack
approvals, SSO, webhooks, notifications or the LLM provider account. Names are compared the way the vault stores them
(``entity_key``: lower case, spaces become underscores), so another spelling of the same entry is caught too.

``tests/security/test_reserved_secrets_f1.py`` scans every ``vault.put`` / ``vault.reveal`` call site: a new internal
name that is not reserved here fails that test.
"""

from __future__ import annotations

from typing import Any

from agentos.storage.models import entity_key

PACK_PREFIX = "pack."

# prefix -> who uses it (some are reserved ahead of use so a pack can never claim them first)
RESERVED_PREFIXES: dict[str, str] = {
    "slack_approvals.": "Slack approvals (signing secret, app token)",
    "oauth.": "OAuth connections",
    "sso.": "single sign-on",
    "scim.": "SCIM provisioning",
    "kms.": "key management",
    "notify.": "notification channels",
    "smtp.": "e-mail delivery",
    "pii.": "PII protection",
    "wh_key_": "webhook signing keys",
    PACK_PREFIX: "secrets of installed packs",
}


def provider_secret_names() -> set[str]:
    """Normalised vault names of LLM / embedding provider keys: the key variables and the provider names."""
    from agentos.integrations.llm.provider_registry import EMBEDDING_REGISTRY, PROVIDER_REGISTRY

    out: set[str] = set()
    for p in [*PROVIDER_REGISTRY, *EMBEDDING_REGISTRY]:
        out.add(entity_key(p["name"]))
        if p.get("api_key_env"):
            out.add(entity_key(p["api_key_env"]))
    return out


def reserved_reason(name: Any) -> str | None:
    """Why ``name`` is reserved for AgentOS itself, or None when a pack may use it."""
    key = entity_key(str(name).strip())
    for prefix, why in RESERVED_PREFIXES.items():
        if key.startswith(prefix):
            return why
    if key in provider_secret_names():
        return "an LLM provider key"
    return None


def pack_secret_name(pack_id: str, name: str) -> str:
    """The vault entry that holds secret ``name`` of pack ``pack_id`` (a pack id never contains a dot)."""
    return f"{PACK_PREFIX}{pack_id}.{name}"
