"""Security review 2026-12-25, F1: every vault name AgentOS uses itself is reserved (static scan, no app).

``REVIEWED`` lists every ``vault.put`` / ``vault.reveal`` call site. A new call site fails the test until someone
adds it here with an example of the name it uses, and that example must be reserved, unless the site handles names
chosen by a user (``USER``) or the vault's own bulk operations (``BULK``).
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from agentos.integrations.approvals.models import APP_TOKEN_NAME, SIGNING_SECRET_NAME
from agentos.integrations.llm.provider_registry import EMBEDDING_REGISTRY, PROVIDER_REGISTRY
from agentos.integrations.oauth.tokens import app_secret_name, conn_tokens_name, pending_verifier_name
from agentos.security.access.sso.config import OIDC_SECRET_NAME
from agentos.security.reserved_secrets import pack_secret_name, reserved_reason

ROOT = Path(__file__).resolve().parents[2]
USER, BULK = "user-chosen name", "bulk operation"
WEBHOOK = "wh_key_0123456789abcdef"
PROVIDER = "GROQ_API_KEY"

REVIEWED: dict[tuple[str, str], str] = {
    ("agentos/integrations/llm/provider_keys.py", "info.name"): PROVIDER,
    ("agentos/integrations/llm/provider_registry.py", "name"): PROVIDER,
    ("agentos/integrations/notify/service.py", "name"): "notify.smtp.ops",
    ("agentos/integrations/oauth/service.py", "app.client_secret_ref"): app_secret_name("x"),
    ("agentos/integrations/oauth/service.py", "pending_verifier_name(state_hash)"): pending_verifier_name("a" * 64),
    ("agentos/integrations/oauth/service.py", "ref"): app_secret_name("x"),
    ("agentos/integrations/oauth/tokens.py", "conn_tokens_name(conn_id)"): conn_tokens_name("x"),
    ("agentos/packs/service.py", "n"): USER,  # migration: checked with reserved_reason first
    ("agentos/packs/service.py", "pack_secret_name(pid, name)"): pack_secret_name("p", "N"),
    ("agentos/packs/service.py", "pack_secret_name(rec.id, n)"): pack_secret_name("p", "N"),
    ("agentos/security/access/sso/runtime.py", "OIDC_SECRET_NAME"): OIDC_SECRET_NAME,
    ("agentos/security/kms/ops.py", "info.name"): BULK,
    ("agentos/storage/transfer.py", "name"): PROVIDER,
    ("agentos_server/approvals/slack.py", "cfg.signing_secret_ref"): SIGNING_SECRET_NAME,
    ("agentos_server/approvals/socket_mode.py", "cfg.app_token_ref or APP_TOKEN_NAME"): APP_TOKEN_NAME,
    ("agentos_server/routes_hooks.py", "webhook.secret_key_ref"): WEBHOOK,
    ("agentos_server/routes_v2/approvals.py", "APP_TOKEN_NAME"): APP_TOKEN_NAME,
    ("agentos_server/routes_v2/approvals.py", "SIGNING_SECRET_NAME"): SIGNING_SECRET_NAME,
    ("agentos_server/routes_v2/builder.py", "env_name"): PROVIDER,
    ("agentos_server/routes_v2/knowledge.py", "env_name"): PROVIDER,
    ("agentos_server/routes_v2/pii.py", "tok"): USER,  # a PII token store, not the vault
    ("agentos_server/routes_v2/providers.py", "req.provider_name"): "groq_gpt_oss_20b",
    ("agentos_server/routes_v2/vault.py", "req.name"): USER,
    ("agentos_server/routes_v2/webhooks.py", "hook.secret_key_ref"): WEBHOOK,
    ("agentos_server/routes_v2/webhooks.py", "secret_key_ref"): WEBHOOK,
    ("agentos_server/worker.py", "name"): USER,  # {"vault": NAME} in a flow
    ("agentos_server/workspace_wiring.py", "name"): USER,  # MCP secret_env (admin)
}


def _call_sites() -> set[tuple[str, str]]:
    found = set()
    for pkg in ("agentos", "agentos_server"):
        for path in (ROOT / pkg).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args):
                    continue
                recv = ast.unparse(node.func.value).lower()
                if node.func.attr == "reveal" or (node.func.attr == "put" and "vault" in recv):
                    found.add((path.relative_to(ROOT).as_posix(), ast.unparse(node.args[0])))
    return found


def test_every_vault_call_site_is_reviewed():
    found = _call_sites()
    assert len(found) > 15  # the scan really finds them
    new = sorted(found - set(REVIEWED))
    assert not new, f"new vault call sites: add them to REVIEWED and reserve their names: {new}"
    assert not sorted(set(REVIEWED) - found), "stale entries in REVIEWED"


@pytest.mark.parametrize("site,name", [(k, v) for k, v in REVIEWED.items() if v not in (USER, BULK)])
def test_every_internal_name_is_reserved(site, name):
    assert reserved_reason(name) is not None, f"{site} uses {name!r}, which a pack could claim"


def test_every_provider_key_is_reserved_in_any_spelling():
    for p in [*PROVIDER_REGISTRY, *EMBEDDING_REGISTRY]:
        assert reserved_reason(p["name"])
        if p.get("api_key_env"):
            assert reserved_reason(p["api_key_env"]) and reserved_reason(p["api_key_env"].lower())
    assert reserved_reason("Slack Approvals.signing_secret")  # same vault entry as slack_approvals.signing_secret


def test_ordinary_names_stay_usable():
    for name in ("SUPPORT_API_KEY", "MAIL_GATEWAY_TOKEN", "slack_bot", "packing.list"):
        assert reserved_reason(name) is None
