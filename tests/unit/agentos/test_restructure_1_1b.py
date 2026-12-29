"""
test_restructure_1_1b.py - Guards for the 2.0 server package move (sub-milestone 1.1b).

Pins:
  - Import matrix: every v1 ``agentos.server.*`` path resolves to the identical
    ``agentos_server.*`` module object and warns once per process.
  - The v1 ``/api/*`` route table is unchanged.
  - Boundary: the core ``agentos`` package never imports ``agentos_server`` or
    any web framework.

All tests run offline with mock LLM [MOCK].
"""

import ast
import importlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
AGENTOS_DIR = REPO_ROOT / "agentos"

ROUTE_MODULES = [
    "agents", "builder", "checkpoints", "crews", "federation", "governance", "health",
    "mcp_plugins", "missions", "packaging", "providers", "runs", "templates", "tools",
]
SERVER_MODULES = ["", ".app", ".models", ".run_manager", ".routes"] + [f".routes.{m}" for m in ROUTE_MODULES]

# v1 /api route table as of 2.0 / 1.1a. Changing it is a public API break (CLAUDE.md rule 3).
V1_API_ROUTES = sorted([
    ("/api/agent-types", "GET"), ("/api/agents", "GET"), ("/api/agents", "POST"),
    ("/api/agents/{name}", "DELETE"), ("/api/agents/{name}", "GET"), ("/api/agents/{name}", "PUT"),
    ("/api/builder/agent", "POST"), ("/api/builder/agent/confirm", "POST"),
    ("/api/builder/crew", "POST"), ("/api/builder/crew/confirm", "POST"),
    ("/api/builder/tool", "POST"), ("/api/builder/tool/confirm", "POST"),
    ("/api/checkpoints", "GET"), ("/api/checkpoints/{mission_name}", "GET"),
    ("/api/crews", "GET"), ("/api/crews", "POST"), ("/api/crews/{name}", "GET"),
    ("/api/federation/missions", "GET"), ("/api/federation/missions", "POST"),
    ("/api/federation/missions/{name}/run", "POST"), ("/api/federation/runs/{run_id}/status", "GET"),
    ("/api/governance/policies", "GET"), ("/api/governance/policies", "POST"),
    ("/api/governance/policies/{policy_id}", "DELETE"), ("/api/health", "GET"),
    ("/api/mcp-plugins", "GET"), ("/api/mcp-plugins", "POST"),
    ("/api/missions", "GET"), ("/api/missions", "POST"), ("/api/missions/{name}", "GET"),
    ("/api/missions/{name}/run", "POST"),
    ("/api/packaging/build", "POST"), ("/api/packaging/install", "POST"),
    ("/api/packaging/sign", "POST"), ("/api/packaging/verify", "POST"),
    ("/api/providers", "GET"), ("/api/providers/fallback-chain", "GET"),
    ("/api/providers/keys", "POST"), ("/api/providers/keys/{provider_name}", "DELETE"),
    ("/api/providers/test/{provider_name}", "POST"),
    ("/api/runs/{run_id}/status", "GET"), ("/api/runs/{run_id}/stream", "WS"),
    ("/api/templates", "GET"), ("/api/templates/{name}/install", "POST"),
    ("/api/tool-types", "GET"), ("/api/tools", "GET"), ("/api/tools", "POST"),
])

# v2 /api/v2 route table for core resource management (1.4) and flows (2.1).
V2_API_ROUTES = sorted([
    # 3.4: access (auth, users, API tokens, legacy token)
    ("/api/v2/auth/status", "GET"), ("/api/v2/auth/setup", "POST"), ("/api/v2/auth/login", "POST"),
    ("/api/v2/auth/logout", "POST"), ("/api/v2/auth/me", "GET"), ("/api/v2/auth/password", "POST"),
    ("/api/v2/auth/tokens", "GET"), ("/api/v2/auth/tokens", "POST"), ("/api/v2/auth/tokens/{token_id}", "DELETE"),
    ("/api/v2/users", "GET"), ("/api/v2/users", "POST"), ("/api/v2/users/{user_id}", "PUT"),
    ("/api/v2/users/{user_id}/password", "POST"), ("/api/v2/users/{user_id}/tokens", "GET"),
    ("/api/v2/users/{user_id}/tokens/{token_id}", "DELETE"),
    ("/api/v2/access/legacy-token", "GET"), ("/api/v2/access/legacy-token", "PUT"),
    ("/api/v2/access/legacy-token/rotate", "POST"),
    # 6.4: MFA (login step + self-service + admin reset) and SSO (admin config, OIDC browser flow)
    ("/api/v2/auth/mfa/verify", "POST"), ("/api/v2/auth/mfa/enrol/start", "POST"),
    ("/api/v2/auth/mfa/enrol/confirm", "POST"), ("/api/v2/auth/mfa", "GET"), ("/api/v2/auth/mfa/setup", "POST"),
    ("/api/v2/auth/mfa/setup/confirm", "POST"), ("/api/v2/auth/mfa/recovery-codes", "POST"),
    ("/api/v2/auth/mfa/disable", "POST"), ("/api/v2/users/{user_id}/mfa/reset", "POST"),
    # 2026-12-29: self sign-up with admin approval, and the access policy (sign-up, optional admin MFA)
    ("/api/v2/auth/signup", "POST"), ("/api/v2/users/{user_id}/approve", "POST"),
    ("/api/v2/users/{user_id}/reject", "POST"), ("/api/v2/access/policy", "GET"), ("/api/v2/access/policy", "PUT"),
    ("/api/v2/sso/config", "GET"), ("/api/v2/sso/config", "PUT"), ("/api/v2/sso/oidc/client-secret", "PUT"),
    ("/api/v2/auth/sso/oidc/start", "GET"), ("/api/v2/auth/sso/oidc/callback", "GET"),
    # 6.4 Part B: SAML browser flow, SCIM token admin, SCIM 2.0 API
    ("/api/v2/auth/sso/saml/start", "GET"), ("/api/v2/auth/sso/saml/acs", "POST"),
    ("/api/v2/sso/scim/tokens", "GET"), ("/api/v2/sso/scim/tokens", "POST"),
    ("/api/v2/sso/scim/tokens/{token_id}", "DELETE"),
    ("/api/v2/scim/v2/ServiceProviderConfig", "GET"),
    ("/api/v2/scim/v2/Users", "GET"), ("/api/v2/scim/v2/Users", "POST"),
    ("/api/v2/scim/v2/Users/{user_id}", "GET"), ("/api/v2/scim/v2/Users/{user_id}", "PUT"),
    ("/api/v2/scim/v2/Users/{user_id}", "PATCH"), ("/api/v2/scim/v2/Users/{user_id}", "DELETE"),
    ("/api/v2/scim/v2/Groups", "GET"), ("/api/v2/scim/v2/Groups", "POST"),
    ("/api/v2/scim/v2/Groups/{group_id}", "GET"), ("/api/v2/scim/v2/Groups/{group_id}", "PUT"),
    ("/api/v2/scim/v2/Groups/{group_id}", "PATCH"), ("/api/v2/scim/v2/Groups/{group_id}", "DELETE"),
    ("/api/v2/agents", "GET"),
    ("/api/v2/agents", "POST"),
    ("/api/v2/agents/tool-options", "GET"),  # 3.1: tools the agent picker may offer
    ("/api/v2/alerts", "GET"),  # 3.3: alerts, rules, notification channels, billing plan
    ("/api/v2/alerts/rules", "GET"),
    ("/api/v2/alerts/rules/{rule_id}", "PUT"),
    ("/api/v2/alerts/{alert_id}/acknowledge", "POST"),
    ("/api/v2/notify/channels", "GET"),
    ("/api/v2/notify/channels", "POST"),
    ("/api/v2/notify/channels/{name}", "PUT"),
    ("/api/v2/notify/channels/{name}", "DELETE"),
    ("/api/v2/notify/channels/{name}/test", "POST"),
    ("/api/v2/providers/{name}/billing-plan", "PUT"),
    ("/api/v2/audit", "GET"),  # 3.1: audit log (read-only)
    ("/api/v2/audit/export", "GET"),
    ("/api/v2/audit/verify", "GET"),
    ("/api/v2/budgets", "GET"),  # 3.2: usage, cost and budgets
    ("/api/v2/budgets", "PUT"),
    # 6.3: compliance (admin only)
    ("/api/v2/compliance/data-map", "GET"),
    ("/api/v2/compliance/data-map/export", "GET"),
    ("/api/v2/compliance/erasure/execute", "POST"),
    ("/api/v2/compliance/erasure/preview", "POST"),
    ("/api/v2/compliance/report", "GET"),
    ("/api/v2/compliance/retention", "GET"),
    ("/api/v2/compliance/retention", "PUT"),
    ("/api/v2/compliance/retention/run", "POST"),
    ("/api/v2/environments/staging-channels", "GET"),  # 4.3 environments
    ("/api/v2/environments/staging-channels", "PUT"),  # 4.3 environments
    ("/api/v2/company-rules", "GET"),  # 6.1 company rules
    ("/api/v2/company-rules", "PUT"),
    ("/api/v2/company-rules/check-flow", "POST"),
    ("/api/v2/company-rules/preview", "POST"),
    ("/api/v2/company-rules/validate", "POST"),
    ("/api/v2/company-rules/versions", "GET"),
    ("/api/v2/company-rules/versions/{n}/approve", "POST"),
    ("/api/v2/company-rules/versions/{n}/reject", "POST"),
    ("/api/v2/flows/{flow_id}/runs/{run_id}/approval-values", "POST"),  # 6.2 PII for approvers
    ("/api/v2/pii/policy", "GET"),  # 6.2 PII
    ("/api/v2/pii/reveal", "POST"),
    ("/api/v2/flows/{flow_id}/runs/{run_id}/approval-votes", "GET"),  # 6.1 two-person approval
    ("/api/v2/flows/{flow_id}/runs/{run_id}/usage", "GET"),
    ("/api/v2/usage", "GET"),
    ("/api/v2/agents/{name}", "DELETE"),
    ("/api/v2/agents/{name}", "GET"),
    ("/api/v2/flows", "GET"),
    ("/api/v2/flows", "POST"),
    ("/api/v2/flows/{flow_id}", "DELETE"),
    ("/api/v2/flows/{flow_id}", "GET"),
    ("/api/v2/flows/{flow_id}", "PUT"),
    ("/api/v2/flows/{flow_id}/archive", "POST"),
    # 4.0: natural-language builder (drafts only; never saves or publishes)
    ("/api/v2/flows/generate", "POST"),
    ("/api/v2/flows/check", "POST"),
    ("/api/v2/flows/{flow_id}/attack-test", "POST"),  # 4.1 "Attack my flow"
    ("/api/v2/flows/{flow_id}/diff", "GET"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/environments", "GET"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/environments/history", "GET"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/environments/production/promote", "POST"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/environments/production/rollback", "POST"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/environments/settings/production", "PUT"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/environments/settings/staging", "PUT"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/environments/staging/promote", "POST"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/environments/staging/rollback", "POST"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/tests", "GET"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests", "POST"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/from-run", "POST"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/from-review", "POST"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/security", "POST"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/run", "POST"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/compare", "POST"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/runs", "GET"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/runs/{suite_run_id}", "GET"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/settings", "GET"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/settings", "PUT"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/{case_id}", "GET"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/{case_id}", "PUT"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/tests/{case_id}", "DELETE"),  # 4.2 flow tests
    ("/api/v2/flow-tests/summary", "GET"),  # 4.2 flow tests
    ("/api/v2/flows/{flow_id}/publish", "POST"),
    ("/api/v2/flows/{flow_id}/runs", "GET"),
    ("/api/v2/flows/{flow_id}/runs", "POST"),
    ("/api/v2/flows/{flow_id}/runs/{run_id}", "GET"),
    ("/api/v2/flows/{flow_id}/runs/{run_id}/approve", "POST"),
    ("/api/v2/flows/{flow_id}/runs/{run_id}/events", "GET"),
    ("/api/v2/flows/{flow_id}/runs/{run_id}/events", "WS"),
    ("/api/v2/flows/{flow_id}/versions", "GET"),
    ("/api/v2/flows/{flow_id}/versions/summary", "GET"),  # 4.3 environments
    ("/api/v2/flows/{flow_id}/versions/{version}", "GET"),
    ("/api/v2/flows/{flow_id}/versions/{version}/archive", "POST"),  # 4.3 environments
    ("/api/v2/knowledge", "GET"),  # 4.5 knowledge bases
    ("/api/v2/knowledge", "POST"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/embedding-providers", "GET"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/{kb_id}", "GET"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/{kb_id}", "PUT"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/{kb_id}", "DELETE"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/{kb_id}/embedding", "PUT"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/{kb_id}/documents", "POST"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/{kb_id}/documents/{doc_id}", "GET"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/{kb_id}/documents/{doc_id}", "DELETE"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/{kb_id}/documents/{doc_id}/quarantine", "POST"),  # 4.5 knowledge bases
    ("/api/v2/knowledge/{kb_id}/search", "POST"),  # 4.5 knowledge bases
    ("/api/v2/mcp-servers", "GET"),
    ("/api/v2/mcp-servers", "POST"),
    ("/api/v2/mcp-servers/{name}", "DELETE"),
    ("/api/v2/mcp-servers/{name}", "GET"),
    # 2.5a: MCP discovery and review (additive)
    ("/api/v2/mcp-servers/{name}/discover", "POST"),
    ("/api/v2/mcp-servers/{name}/enable", "POST"),
    ("/api/v2/mcp-servers/{name}/launch-preview", "GET"),
    ("/api/v2/mcp-servers/{name}/tools/{tool}/approve", "POST"),
    ("/api/v2/mcp-servers/{name}/tools/{tool}/revoke", "POST"),
    ("/api/v2/me/onboarding", "GET"),  # 5.7b: own first-run checklist (additive)
    ("/api/v2/me/onboarding", "PUT"),
    ("/api/v2/me/preferences", "GET"),  # UI themes: own theme and effects level (additive)
    ("/api/v2/me/preferences", "PUT"),
    ("/api/v2/node-specs", "GET"),
    ("/api/v2/overview", "GET"),  # 2.4e: read-only Overview aggregate (additive)
    # 5.1: OAuth provider apps, connections and the (state-authenticated) callback (additive)
    ("/api/v2/oauth/providers", "GET"),
    ("/api/v2/oauth/apps", "GET"),
    ("/api/v2/oauth/apps", "POST"),
    ("/api/v2/oauth/apps/{app_id}", "PUT"),
    ("/api/v2/oauth/apps/{app_id}", "DELETE"),
    ("/api/v2/oauth/connections", "GET"),
    ("/api/v2/oauth/connections/start", "POST"),
    ("/api/v2/oauth/connections/{conn_id}/reauthorize", "POST"),
    ("/api/v2/oauth/connections/{conn_id}/disconnect", "POST"),
    ("/api/v2/oauth/connections/{conn_id}/sharing", "PUT"),
    ("/api/v2/oauth/callback", "GET"),
    # 5.2: remote approvals: Slack interactions (signed), identity links, approval settings, email page (additive)
    ("/api/v2/integrations/slack/interactions", "POST"),
    ("/api/v2/integrations/slack/config", "GET"),
    ("/api/v2/integrations/slack/config", "PUT"),
    ("/api/v2/integrations/slack/links", "GET"),
    ("/api/v2/integrations/slack/links", "POST"),
    ("/api/v2/integrations/slack/links/start", "POST"),
    ("/api/v2/integrations/slack/links/{lid}", "DELETE"),
    ("/api/v2/integrations/slack/links/all", "GET"),
    ("/api/v2/flows/{flow_id}/approval-settings", "GET"),
    ("/api/v2/flows/{flow_id}/approval-settings", "PUT"),
    ("/api/v2/flows/{flow_id}/runs/{run_id}/approval-requests", "GET"),
    ("/api/v2/approvals/email/open", "POST"),
    ("/api/v2/approvals/email/decide", "POST"),
    # 5.3: packs v2, pack policy proposals, publisher trust store, prompt templates (additive)
    ("/api/v2/packs", "GET"),
    # 5.4: official packs gallery (additive)
    ("/api/v2/packs/official", "GET"),
    ("/api/v2/packs/official/{pack_id}/preview", "POST"),
    ("/api/v2/packs/official/{pack_id}/install", "POST"),
    ("/api/v2/packs/preview", "POST"),
    ("/api/v2/packs/install", "POST"),
    ("/api/v2/packs/export", "POST"),
    ("/api/v2/packs/import-skill", "POST"),
    ("/api/v2/packs/{pack_id}", "GET"),
    ("/api/v2/packs/{pack_id}", "DELETE"),
    ("/api/v2/packs/{pack_id}/upgrade-preview", "POST"),
    ("/api/v2/packs/{pack_id}/upgrade", "POST"),
    ("/api/v2/packs/{pack_id}/uninstall-preview", "GET"),
    ("/api/v2/packs/{pack_id}/models", "GET"),
    ("/api/v2/packs/{pack_id}/setup", "POST"),
    ("/api/v2/packs/{pack_id}/tests", "POST"),
    ("/api/v2/pack-policy", "GET"),
    ("/api/v2/pack-policy/{entry_id}/approve", "POST"),
    ("/api/v2/pack-policy/{entry_id}/reject", "POST"),
    ("/api/v2/pack-trust", "GET"),
    ("/api/v2/pack-trust", "POST"),
    ("/api/v2/pack-trust/{fingerprint}", "DELETE"),
    ("/api/v2/prompt-templates", "GET"),
    ("/api/v2/providers", "GET"),
    ("/api/v2/providers/fallback", "GET"),
    ("/api/v2/providers/fallback", "PUT"),
    ("/api/v2/providers/local", "POST"),  # 4.4 local models & offline mode
    ("/api/v2/providers/local/{name}", "DELETE"),
    ("/api/v2/providers/ollama/discover", "GET"),
    ("/api/v2/providers/test-connection", "POST"),
    # 3.6a: review queue (additive)
    ("/api/v2/review/export", "GET"),
    ("/api/v2/review/items", "GET"),
    ("/api/v2/review/items/{item_id}", "GET"),
    ("/api/v2/review/items/{item_id}/skip", "POST"),
    ("/api/v2/review/items/{item_id}/verdict", "POST"),
    ("/api/v2/review/metrics/{flow_id}", "GET"),
    ("/api/v2/review/sampling/{flow_id}", "GET"),
    ("/api/v2/review/sampling/{flow_id}", "PUT"),
    ("/api/v2/review/send-to-review", "POST"),
    ("/api/v2/sandbox/settings", "GET"),  # 3.5: sandbox (additive)
    ("/api/v2/sandbox/settings", "PUT"),
    ("/api/v2/sandbox/status", "GET"),
    ("/api/v2/sandbox/test", "POST"),
    ("/api/v2/sandbox/wasm/install", "POST"),
    ("/api/v2/schedules", "GET"),
    ("/api/v2/schedules", "POST"),
    ("/api/v2/schedules/{schedule_id}", "DELETE"),
    ("/api/v2/schedules/{schedule_id}", "GET"),
    ("/api/v2/schedules/{schedule_id}", "PUT"),
    ("/api/v2/schedules/{schedule_id}/environment", "PUT"),  # 4.3 environments
    ("/api/v2/squads", "GET"),
    ("/api/v2/squads", "POST"),
    ("/api/v2/squads/{name}", "DELETE"),
    ("/api/v2/squads/{name}", "GET"),
    ("/api/v2/system/offline-status", "GET"),  # 4.4 local models & offline mode
    ("/api/v2/system/settings", "GET"),
    ("/api/v2/system/settings", "PUT"),
    ("/api/v2/tools", "GET"),
    ("/api/v2/tools", "POST"),
    ("/api/v2/tools/{name}", "DELETE"),
    ("/api/v2/tools/{name}", "GET"),
    ("/api/v2/vault/keys", "GET"),
    ("/api/v2/vault/keys", "POST"),
    ("/api/v2/vault/keys/{name}", "DELETE"),
    ("/api/v2/webhooks", "GET"),
    ("/api/v2/webhooks", "POST"),
    ("/api/v2/webhooks/{webhook_id}", "DELETE"),
    ("/api/v2/webhooks/{webhook_id}", "GET"),
    ("/api/v2/webhooks/{webhook_id}", "PUT"),
    ("/api/v2/webhooks/{webhook_id}/environment", "PUT"),  # 4.3 environments
    ("/api/v2/webhooks/{webhook_id}/rotate", "POST"),
    # 6.5: workspaces (additive): my workspaces + explicit switch, members, super-admin, per-workspace Slack
    ("/api/v2/workspaces", "GET"),
    ("/api/v2/auth/workspace", "POST"),
    ("/api/v2/workspace/members", "GET"),
    ("/api/v2/workspace/members", "PUT"),
    ("/api/v2/workspace/members/{user_id}", "DELETE"),
    ("/api/v2/super/workspaces", "GET"),
    ("/api/v2/super/workspaces", "POST"),
    ("/api/v2/super/workspaces/{workspace_id}/status", "PUT"),
    ("/api/v2/super/workspaces/{workspace_id}/members", "PUT"),
    ("/api/v2/super/audit", "GET"),
    ("/api/v2/integrations/slack/interactions/{workspace_id}", "POST"),
    # 6.6a: key management (additive)
    ("/api/v2/system/kms", "GET"),
    ("/api/v2/system/kms/rotate", "POST"),
])

FORBIDDEN_IN_CORE = {"agentos_server", "fastapi", "starlette", "uvicorn"}


def _run_python(code: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "AGENTOS_MOCK_LLM": "1", "PYTHONIOENCODING": "utf-8"}
    bootstrap = (
        "try:\n"
        "    import appdirs, os\n"
        "    appdirs._get_win_folder = lambda c: os.environ.get('LOCALAPPDATA', '') or os.environ.get('APPDATA', '')\n"
        "except Exception:\n"
        "    pass\n"
    )
    return subprocess.run(
        [sys.executable, "-c", bootstrap + code], cwd=REPO_ROOT, env=env,
        capture_output=True, text=True, timeout=180,
    )


def _iter_routes(routes, prefix=""):
    for r in routes:
        if hasattr(r, "original_router"):
            p = prefix + getattr(getattr(r, "include_context", None), "prefix", "")
            yield from _iter_routes(r.original_router.routes, p)
        elif hasattr(r, "routes"):
            p = prefix + getattr(r, "path", "")
            yield from _iter_routes(r.routes, p)
        else:
            yield prefix, r


def _route_table(app):
    table = set()
    for prefix, route in _iter_routes(app.routes):
        raw_path = getattr(route, "path", "")
        path = prefix + raw_path if not raw_path.startswith(prefix) else raw_path
        if not path.startswith("/api") or path.startswith("/api/v2"):
            continue
        methods = getattr(route, "methods", None)
        if not methods:
            table.add((path, "WS"))
        else:
            for method in sorted(methods):
                if method != "HEAD":
                    table.add((path, method))
    return sorted(table)


def _v2_route_table(app):
    table = set()
    for prefix, route in _iter_routes(app.routes):
        raw_path = getattr(route, "path", "")
        path = prefix + raw_path if not raw_path.startswith(prefix) else raw_path
        if not path.startswith("/api/v2"):
            continue
        methods = getattr(route, "methods", None)
        if not methods:
            table.add((path, "WS"))
        else:
            for method in sorted(methods):
                if method != "HEAD":
                    table.add((path, method))
    return sorted(table)


# ---------------------------------------------------------------------------
# Import matrix
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("suffix", SERVER_MODULES)
def test_old_import_path_is_same_module(suffix):
    new = importlib.import_module("agentos_server" + suffix)
    old = importlib.import_module("agentos.server" + suffix)
    if suffix:
        assert old is new
    else:
        # The package itself is the shim; its submodules are aliases.
        assert old.__name__ == "agentos.server"


def test_old_from_imports_return_same_objects():
    from agentos.server.app import create_app as old_create_app
    from agentos.server.run_manager import RunManager as OldRunManager
    from agentos_server.app import create_app
    from agentos_server.run_manager import RunManager

    assert old_create_app is create_app
    assert OldRunManager is RunManager


def test_shim_warns_exactly_once_per_process():
    proc = _run_python(
        "import warnings\n"
        "with warnings.catch_warnings(record=True) as caught:\n"
        "    warnings.simplefilter('always')\n"
        "    import agentos.server.app\n"
        "    import agentos.server.routes.runs\n"
        "    from agentos.server import models\n"
        "msgs = [str(w.message) for w in caught if 'agentos.server is deprecated' in str(w.message)]\n"
        "print(len(msgs), all(issubclass(w.category, DeprecationWarning) for w in caught\n"
        "      if 'agentos.server is deprecated' in str(w.message)))\n"
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == "1 True"


def test_importing_shim_package_is_lazy():
    proc = _run_python(
        "import sys, agentos.server\n"
        "print('agentos_server' in sys.modules)\n"
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == "False"


def test_old_uvicorn_factory_path_resolves():
    # uvicorn resolves "module:attr" via importlib; this is the same lookup.
    module_name, attr = "agentos.server.app:create_app".split(":")
    factory = getattr(importlib.import_module(module_name), attr)
    from agentos_server.app import create_app
    assert factory is create_app


# ---------------------------------------------------------------------------
# /api route table
# ---------------------------------------------------------------------------

def test_v1_api_route_table_unchanged(tmp_path):
    from agentos_server.app import create_app
    assert _route_table(create_app(str(tmp_path))) == V1_API_ROUTES


def test_v2_api_route_table(tmp_path):
    from agentos_server.app import create_app
    assert _v2_route_table(create_app(str(tmp_path))) == V2_API_ROUTES


def test_api_route_table_same_via_old_path(tmp_path):
    from agentos.server.app import create_app as old_create_app
    from agentos_server.app import create_app
    assert _route_table(old_create_app(str(tmp_path))) == _route_table(create_app(str(tmp_path)))
    assert _v2_route_table(old_create_app(str(tmp_path))) == _v2_route_table(create_app(str(tmp_path)))


# ---------------------------------------------------------------------------
# Boundary: agentos never imports agentos_server or a web framework
# ---------------------------------------------------------------------------

def _imported_top_level_names(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.lineno, node.module.split(".")[0]


def test_core_source_has_no_server_or_web_framework_imports():
    offenders = []
    for path in AGENTOS_DIR.rglob("*.py"):
        # Test suites may import the server to exercise it; only library code is bound.
        if any(part in {"__pycache__", "frontend", "node_modules", "tests"} for part in path.parts):
            continue
        for lineno, name in _imported_top_level_names(path):
            if name in FORBIDDEN_IN_CORE:
                offenders.append(f"{path.relative_to(REPO_ROOT)}:{lineno} imports {name}")
    assert offenders == []


def test_importing_agentos_does_not_load_agentos_server():
    # Note: fastapi itself IS loaded at runtime, transitively by crewai
    # (crewai/a2a/auth/server_schemes.py). That is a third-party import and is
    # covered by the AST check above for our own code.
    proc = _run_python("import sys, agentos; print('agentos_server' in sys.modules)")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == "False"
