"""3.4: the capability every /api route needs (deny by default). Design: docs/evidence/3.4.md.

Key: (METHOD, route template) exactly as the route table prints it (``WS`` for WebSocket routes). A route that is
not listed here is refused (403) for every caller, admins included; tests/integration/server/test_access_api_3_4.py
fails if any route of the app is missing. Capabilities: public, slack_signed (5.2), self, read, approve, build, admin
(agentos/security/access/permissions.py says which role has which).
"""

from __future__ import annotations

from typing import Optional

_V1 = "/api"
_V2 = "/api/v2"

PERMISSIONS: dict[tuple[str, str], str] = {
    # ------------------------------------------------------------------ v1 (/api)
    ("GET", f"{_V1}/health"): "public",
    ("GET", f"{_V1}/agent-types"): "read",
    ("GET", f"{_V1}/agents"): "read",
    ("POST", f"{_V1}/agents"): "build",
    ("GET", f"{_V1}/agents/{{name}}"): "read",
    ("PUT", f"{_V1}/agents/{{name}}"): "build",
    ("DELETE", f"{_V1}/agents/{{name}}"): "build",
    ("POST", f"{_V1}/builder/agent"): "build",
    ("POST", f"{_V1}/builder/agent/confirm"): "build",
    ("POST", f"{_V1}/builder/crew"): "build",
    ("POST", f"{_V1}/builder/crew/confirm"): "build",
    ("POST", f"{_V1}/builder/tool"): "build",
    ("POST", f"{_V1}/builder/tool/confirm"): "build",
    ("GET", f"{_V1}/checkpoints"): "read",
    ("GET", f"{_V1}/checkpoints/{{mission_name}}"): "read",
    ("GET", f"{_V1}/crews"): "read",
    ("POST", f"{_V1}/crews"): "build",
    ("GET", f"{_V1}/crews/{{name}}"): "read",
    ("GET", f"{_V1}/federation/missions"): "read",
    ("POST", f"{_V1}/federation/missions"): "build",
    ("POST", f"{_V1}/federation/missions/{{name}}/run"): "build",
    ("GET", f"{_V1}/federation/runs/{{run_id}}/status"): "read",
    ("GET", f"{_V1}/governance/policies"): "read",
    ("POST", f"{_V1}/governance/policies"): "admin",
    ("DELETE", f"{_V1}/governance/policies/{{policy_id}}"): "admin",
    ("GET", f"{_V1}/mcp-plugins"): "read",
    ("POST", f"{_V1}/mcp-plugins"): "admin",
    ("GET", f"{_V1}/missions"): "read",
    ("POST", f"{_V1}/missions"): "build",
    ("GET", f"{_V1}/missions/{{name}}"): "read",
    ("POST", f"{_V1}/missions/{{name}}/run"): "build",
    ("POST", f"{_V1}/packaging/build"): "build",
    ("POST", f"{_V1}/packaging/verify"): "build",
    ("POST", f"{_V1}/packaging/sign"): "admin",
    ("POST", f"{_V1}/packaging/install"): "admin",
    ("GET", f"{_V1}/providers"): "read",
    ("GET", f"{_V1}/providers/fallback-chain"): "read",
    ("POST", f"{_V1}/providers/keys"): "instance_admin",
    ("DELETE", f"{_V1}/providers/keys/{{provider_name}}"): "instance_admin",
    ("POST", f"{_V1}/providers/test/{{provider_name}}"): "instance_admin",
    ("GET", f"{_V1}/runs/{{run_id}}/status"): "read",
    ("WS", f"{_V1}/runs/{{run_id}}/stream"): "read",
    ("GET", f"{_V1}/templates"): "read",
    ("POST", f"{_V1}/templates/{{name}}/install"): "build",
    ("GET", f"{_V1}/tool-types"): "read",
    ("GET", f"{_V1}/tools"): "read",
    ("POST", f"{_V1}/tools"): "build",
    # ------------------------------------------------------------------ v2 core resources
    ("GET", f"{_V2}/agents"): "read",
    ("POST", f"{_V2}/agents"): "build",
    ("GET", f"{_V2}/agents/tool-options"): "read",
    ("GET", f"{_V2}/agents/{{name}}"): "read",
    ("DELETE", f"{_V2}/agents/{{name}}"): "build",
    ("GET", f"{_V2}/squads"): "read",
    ("POST", f"{_V2}/squads"): "build",
    ("GET", f"{_V2}/squads/{{name}}"): "read",
    ("DELETE", f"{_V2}/squads/{{name}}"): "build",
    ("GET", f"{_V2}/tools"): "read",
    ("POST", f"{_V2}/tools"): "build",
    ("GET", f"{_V2}/tools/{{name}}"): "read",
    ("DELETE", f"{_V2}/tools/{{name}}"): "build",
    ("GET", f"{_V2}/node-specs"): "read",
    ("GET", f"{_V2}/overview"): "read",
    # flows, versions, runs, approvals
    ("GET", f"{_V2}/flows"): "read",
    ("POST", f"{_V2}/flows"): "build",
    ("GET", f"{_V2}/flows/{{flow_id}}"): "read",
    ("PUT", f"{_V2}/flows/{{flow_id}}"): "build",
    ("DELETE", f"{_V2}/flows/{{flow_id}}"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/archive"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/publish"): "build",
    ("GET", f"{_V2}/flows/{{flow_id}}/versions"): "read",
    ("GET", f"{_V2}/flows/{{flow_id}}/versions/{{version}}"): "read",
    ("GET", f"{_V2}/flows/{{flow_id}}/runs"): "read",
    ("POST", f"{_V2}/flows/{{flow_id}}/runs"): "build",
    ("GET", f"{_V2}/flows/{{flow_id}}/runs/{{run_id}}"): "read",
    ("POST", f"{_V2}/flows/{{flow_id}}/runs/{{run_id}}/approve"): "approve",
    ("POST", f"{_V2}/flows/{{flow_id}}/runs/{{run_id}}/approval-values"): "approve",  # 6.2: PII resolved, audited
    ("GET", f"{_V2}/flows/{{flow_id}}/runs/{{run_id}}/approval-votes"): "read",  # 6.1 Part B
    ("GET", f"{_V2}/flows/{{flow_id}}/runs/{{run_id}}/events"): "read",
    ("WS", f"{_V2}/flows/{{flow_id}}/runs/{{run_id}}/events"): "read",
    ("GET", f"{_V2}/flows/{{flow_id}}/runs/{{run_id}}/usage"): "read",
    # 4.3: versions, environments, promote / rollback, diffs. Staging: builder; production: admin.
    ("GET", f"{_V2}/flows/{{flow_id}}/environments"): "read",
    ("GET", f"{_V2}/flows/{{flow_id}}/environments/history"): "read",
    ("GET", f"{_V2}/flows/{{flow_id}}/versions/summary"): "read",
    ("GET", f"{_V2}/flows/{{flow_id}}/diff"): "read",
    ("POST", f"{_V2}/flows/{{flow_id}}/environments/staging/promote"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/environments/staging/rollback"): "build",
    ("PUT", f"{_V2}/flows/{{flow_id}}/environments/settings/staging"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/versions/{{version}}/archive"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/environments/production/promote"): "admin",
    ("POST", f"{_V2}/flows/{{flow_id}}/environments/production/rollback"): "admin",
    ("PUT", f"{_V2}/flows/{{flow_id}}/environments/settings/production"): "admin",
    ("GET", f"{_V2}/environments/staging-channels"): "admin",
    ("PUT", f"{_V2}/environments/staging-channels"): "admin",
    # 4.0 natural-language builder: drafts only (never saved or published here); model calls cost money
    ("POST", f"{_V2}/flows/generate"): "build",
    ("POST", f"{_V2}/flows/check"): "build",
    # 4.1 "Attack my flow": isolated copy, adversarial MOCK model, fake sinks; nothing saved or sent
    ("POST", f"{_V2}/flows/{{flow_id}}/attack-test"): "build",
    # 4.2 flow test cases: viewers read cases/results; builders create, edit, run, compare and set the gate. The
    # admin-only options (live tools, include secret values) are checked in the handlers and audited.
    ("GET", f"{_V2}/flows/{{flow_id}}/tests"): "read",
    ("POST", f"{_V2}/flows/{{flow_id}}/tests"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/tests/from-run"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/tests/from-review"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/tests/security"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/tests/run"): "build",
    ("POST", f"{_V2}/flows/{{flow_id}}/tests/compare"): "build",
    ("GET", f"{_V2}/flows/{{flow_id}}/tests/runs"): "read",
    ("GET", f"{_V2}/flows/{{flow_id}}/tests/runs/{{suite_run_id}}"): "read",
    ("GET", f"{_V2}/flows/{{flow_id}}/tests/settings"): "read",
    ("PUT", f"{_V2}/flows/{{flow_id}}/tests/settings"): "build",
    ("GET", f"{_V2}/flows/{{flow_id}}/tests/{{case_id}}"): "read",
    ("PUT", f"{_V2}/flows/{{flow_id}}/tests/{{case_id}}"): "build",
    ("DELETE", f"{_V2}/flows/{{flow_id}}/tests/{{case_id}}"): "build",
    ("GET", f"{_V2}/flow-tests/summary"): "read",
    # triggers
    ("GET", f"{_V2}/schedules"): "read",
    ("POST", f"{_V2}/schedules"): "build",
    ("GET", f"{_V2}/schedules/{{schedule_id}}"): "read",
    ("PUT", f"{_V2}/schedules/{{schedule_id}}"): "build",
    ("DELETE", f"{_V2}/schedules/{{schedule_id}}"): "build",
    ("PUT", f"{_V2}/schedules/{{schedule_id}}/environment"): "admin",  # 4.3
    ("GET", f"{_V2}/webhooks"): "read",
    ("POST", f"{_V2}/webhooks"): "build",
    ("GET", f"{_V2}/webhooks/{{webhook_id}}"): "read",
    ("PUT", f"{_V2}/webhooks/{{webhook_id}}"): "build",
    ("DELETE", f"{_V2}/webhooks/{{webhook_id}}"): "build",
    ("POST", f"{_V2}/webhooks/{{webhook_id}}/rotate"): "build",
    ("PUT", f"{_V2}/webhooks/{{webhook_id}}/environment"): "admin",  # 4.3
    # usage, alerts
    ("GET", f"{_V2}/usage"): "read",
    ("GET", f"{_V2}/budgets"): "read",
    ("PUT", f"{_V2}/budgets"): "admin",
    ("GET", f"{_V2}/alerts"): "read",
    ("GET", f"{_V2}/alerts/rules"): "read",
    ("PUT", f"{_V2}/alerts/rules/{{rule_id}}"): "admin",
    ("POST", f"{_V2}/alerts/{{alert_id}}/acknowledge"): "approve",
    # models and keys
    ("GET", f"{_V2}/providers"): "read",
    ("GET", f"{_V2}/providers/fallback"): "read",
    ("PUT", f"{_V2}/providers/fallback"): "admin",
    ("POST", f"{_V2}/providers/test-connection"): "admin",
    ("PUT", f"{_V2}/providers/{{name}}/billing-plan"): "admin",
    # 4.4 local models
    ("GET", f"{_V2}/providers/ollama/discover"): "read",
    ("POST", f"{_V2}/providers/local"): "admin",
    ("DELETE", f"{_V2}/providers/local/{{name}}"): "admin",
    ("GET", f"{_V2}/vault/keys"): "admin",
    ("POST", f"{_V2}/vault/keys"): "admin",
    ("DELETE", f"{_V2}/vault/keys/{{name}}"): "admin",
    # MCP servers and tool review (GET shows commands and env names: admin)
    ("GET", f"{_V2}/mcp-servers"): "admin",
    ("POST", f"{_V2}/mcp-servers"): "admin",
    ("GET", f"{_V2}/mcp-servers/{{name}}"): "admin",
    ("DELETE", f"{_V2}/mcp-servers/{{name}}"): "admin",
    ("POST", f"{_V2}/mcp-servers/{{name}}/discover"): "admin",
    ("POST", f"{_V2}/mcp-servers/{{name}}/enable"): "admin",
    ("GET", f"{_V2}/mcp-servers/{{name}}/launch-preview"): "admin",
    ("POST", f"{_V2}/mcp-servers/{{name}}/tools/{{tool}}/approve"): "admin",
    ("POST", f"{_V2}/mcp-servers/{{name}}/tools/{{tool}}/revoke"): "admin",
    # notification channels
    ("GET", f"{_V2}/notify/channels"): "admin",
    ("POST", f"{_V2}/notify/channels"): "admin",
    ("PUT", f"{_V2}/notify/channels/{{name}}"): "admin",
    ("DELETE", f"{_V2}/notify/channels/{{name}}"): "admin",
    ("POST", f"{_V2}/notify/channels/{{name}}/test"): "admin",
    # audit log
    ("GET", f"{_V2}/audit"): "admin",
    ("GET", f"{_V2}/audit/verify"): "admin",
    ("GET", f"{_V2}/audit/export"): "admin",
    # ------------------------------------------------------------------ 3.4 access
    ("GET", f"{_V2}/auth/status"): "public",
    ("POST", f"{_V2}/auth/setup"): "public",   # only while no user exists, and only with the local API token
    ("POST", f"{_V2}/auth/login"): "public",
    ("POST", f"{_V2}/auth/signup"): "public",  # only when an admin turned sign-up on; result: pending, no access
    ("POST", f"{_V2}/auth/logout"): "self",
    ("GET", f"{_V2}/auth/me"): "self",
    ("POST", f"{_V2}/auth/password"): "self",
    ("GET", f"{_V2}/auth/tokens"): "self",
    ("POST", f"{_V2}/auth/tokens"): "self",
    ("DELETE", f"{_V2}/auth/tokens/{{token_id}}"): "self",
    # 5.7b: own first-run checklist progress (UI state only; the user id comes from the principal)
    ("GET", f"{_V2}/me/onboarding"): "self",
    ("PUT", f"{_V2}/me/onboarding"): "self",
    # UI themes: own appearance preferences (looks only; the user id comes from the principal)
    ("GET", f"{_V2}/me/preferences"): "self",
    ("PUT", f"{_V2}/me/preferences"): "self",
    # 6.1: company rules. Admins write (audited, optionally two admins); everyone signed in can read the rules that
    # govern them; builders can see which rules apply to the nodes of a flow they edit.
    ("GET", f"{_V2}/company-rules"): "read",
    ("GET", f"{_V2}/company-rules/versions"): "read",
    ("POST", f"{_V2}/company-rules/validate"): "admin",
    ("POST", f"{_V2}/company-rules/preview"): "admin",
    ("PUT", f"{_V2}/company-rules"): "admin",
    ("POST", f"{_V2}/company-rules/versions/{{n}}/approve"): "admin",
    ("POST", f"{_V2}/company-rules/versions/{{n}}/reject"): "admin",
    ("POST", f"{_V2}/company-rules/check-flow"): "build",
    ("GET", f"{_V2}/pii/policy"): "read",  # 6.2
    ("POST", f"{_V2}/pii/reveal"): "admin",  # 6.2: audited before the value is returned
    ("GET", f"{_V2}/users"): "instance_admin",
    ("POST", f"{_V2}/users"): "instance_admin",
    ("PUT", f"{_V2}/users/{{user_id}}"): "instance_admin",
    ("POST", f"{_V2}/users/{{user_id}}/password"): "instance_admin",
    ("GET", f"{_V2}/users/{{user_id}}/tokens"): "instance_admin",
    ("DELETE", f"{_V2}/users/{{user_id}}/tokens/{{token_id}}"): "instance_admin",
    # ------------------------------------------------------------------ 6.4 MFA and SSO (docs/evidence/6.4.md)
    # MFA during login: no principal yet; the handler requires the pending token from /auth/login (not a session).
    ("POST", f"{_V2}/auth/mfa/verify"): "public",
    ("POST", f"{_V2}/auth/mfa/enrol/start"): "public",
    ("POST", f"{_V2}/auth/mfa/enrol/confirm"): "public",
    # MFA for the signed-in user (session only: an API token cannot change the second factor)
    ("GET", f"{_V2}/auth/mfa"): "self",
    ("POST", f"{_V2}/auth/mfa/setup"): "self",
    ("POST", f"{_V2}/auth/mfa/setup/confirm"): "self",
    ("POST", f"{_V2}/auth/mfa/recovery-codes"): "self",
    ("POST", f"{_V2}/auth/mfa/disable"): "self",
    ("POST", f"{_V2}/users/{{user_id}}/mfa/reset"): "instance_admin",
    ("POST", f"{_V2}/users/{{user_id}}/approve"): "instance_admin",
    ("POST", f"{_V2}/users/{{user_id}}/reject"): "instance_admin",
    # SSO: admin config; the OIDC browser flow is public (state + nonce + PKCE + binding cookie protect it)
    ("GET", f"{_V2}/sso/config"): "instance_admin",
    ("PUT", f"{_V2}/sso/config"): "instance_admin",
    ("PUT", f"{_V2}/sso/oidc/client-secret"): "instance_admin",
    ("GET", f"{_V2}/auth/sso/oidc/start"): "public",
    ("GET", f"{_V2}/auth/sso/oidc/callback"): "public",
    # 6.4 Part B: SAML. The ACS is saml_signed: no session / CSRF / PAT (the IdP posts cross-site); the HANDLER
    # verifies the signed assertion, the pending AuthnRequest (single use) and the browser binding cookie.
    ("GET", f"{_V2}/auth/sso/saml/start"): "public",
    ("POST", f"{_V2}/auth/sso/saml/acs"): "saml_signed",
    # 6.4 Part B: SCIM tokens (admin, the create route refuses API tokens) and the SCIM API (scim_bearer: the
    # HANDLER requires a SCIM bearer token; a session or AgentOS API token grants nothing there).
    ("GET", f"{_V2}/sso/scim/tokens"): "instance_admin",
    ("POST", f"{_V2}/sso/scim/tokens"): "instance_admin",
    ("DELETE", f"{_V2}/sso/scim/tokens/{{token_id}}"): "instance_admin",
    ("GET", f"{_V2}/scim/v2/ServiceProviderConfig"): "scim_bearer",
    ("GET", f"{_V2}/scim/v2/Users"): "scim_bearer",
    ("POST", f"{_V2}/scim/v2/Users"): "scim_bearer",
    ("GET", f"{_V2}/scim/v2/Users/{{user_id}}"): "scim_bearer",
    ("PUT", f"{_V2}/scim/v2/Users/{{user_id}}"): "scim_bearer",
    ("PATCH", f"{_V2}/scim/v2/Users/{{user_id}}"): "scim_bearer",
    ("DELETE", f"{_V2}/scim/v2/Users/{{user_id}}"): "scim_bearer",
    ("GET", f"{_V2}/scim/v2/Groups"): "scim_bearer",
    ("POST", f"{_V2}/scim/v2/Groups"): "scim_bearer",
    ("GET", f"{_V2}/scim/v2/Groups/{{group_id}}"): "scim_bearer",
    ("PUT", f"{_V2}/scim/v2/Groups/{{group_id}}"): "scim_bearer",
    ("PATCH", f"{_V2}/scim/v2/Groups/{{group_id}}"): "scim_bearer",
    ("DELETE", f"{_V2}/scim/v2/Groups/{{group_id}}"): "scim_bearer",
    ("GET", f"{_V2}/access/policy"): "instance_admin",
    ("PUT", f"{_V2}/access/policy"): "instance_admin",
    ("GET", f"{_V2}/access/legacy-token"): "instance_admin",
    ("PUT", f"{_V2}/access/legacy-token"): "instance_admin",
    ("POST", f"{_V2}/access/legacy-token/rotate"): "instance_admin",
    # ------------------------------------------------------------------ 3.5 sandbox (settings changes are audited)
    ("GET", f"{_V2}/sandbox/status"): "read",
    ("GET", f"{_V2}/sandbox/settings"): "instance_admin",
    ("PUT", f"{_V2}/sandbox/settings"): "instance_admin",
    ("POST", f"{_V2}/sandbox/test"): "instance_admin",
    ("POST", f"{_V2}/sandbox/wasm/install"): "instance_admin",
    # ------------------------------------------------------------------ 4.4 system settings
    ("GET", f"{_V2}/system/settings"): "read",
    ("PUT", f"{_V2}/system/settings"): "instance_admin",
    ("GET", f"{_V2}/system/kms"): "instance_admin",  # 6.6a
    ("POST", f"{_V2}/system/kms/rotate"): "instance_admin",  # 6.6a (session only, audited)
    ("GET", f"{_V2}/system/offline-status"): "read",
    # ------------------------------------------------------------------ 3.6a review queue
    ("GET", f"{_V2}/review/items"): "read",
    ("GET", f"{_V2}/review/items/{{item_id}}"): "read",
    ("POST", f"{_V2}/review/items/{{item_id}}/verdict"): "review",
    ("POST", f"{_V2}/review/items/{{item_id}}/skip"): "review",
    ("GET", f"{_V2}/review/sampling/{{flow_id}}"): "read",
    ("PUT", f"{_V2}/review/sampling/{{flow_id}}"): "build",
    ("POST", f"{_V2}/review/send-to-review"): "build",
    ("GET", f"{_V2}/review/metrics/{{flow_id}}"): "read",
    ("GET", f"{_V2}/review/export"): "admin",
    # ------------------------------------------------------------------ 4.5 knowledge bases (docs/evidence/4.5.md D9)
    # Handlers add: confidential / secret KBs are admin-only (404 for others); changing a KB's level is admin-only.
    ("GET", f"{_V2}/knowledge"): "read",
    ("GET", f"{_V2}/knowledge/embedding-providers"): "read",
    ("POST", f"{_V2}/knowledge"): "build",
    ("GET", f"{_V2}/knowledge/{{kb_id}}"): "read",
    ("PUT", f"{_V2}/knowledge/{{kb_id}}"): "build",
    ("PUT", f"{_V2}/knowledge/{{kb_id}}/embedding"): "admin",
    ("DELETE", f"{_V2}/knowledge/{{kb_id}}"): "admin",
    ("POST", f"{_V2}/knowledge/{{kb_id}}/documents"): "build",
    ("GET", f"{_V2}/knowledge/{{kb_id}}/documents/{{doc_id}}"): "read",
    ("DELETE", f"{_V2}/knowledge/{{kb_id}}/documents/{{doc_id}}"): "admin",
    ("POST", f"{_V2}/knowledge/{{kb_id}}/documents/{{doc_id}}/quarantine"): "admin",
    ("POST", f"{_V2}/knowledge/{{kb_id}}/search"): "read",
    # ------------------------------------------------------------------ 5.1 OAuth connections (docs/evidence/5.1.md D11)
    # Handlers add: a builder sees and uses only own or admin-shared connections; disconnect / re-authorize: owner or
    # admin. The callback is public but state-authenticated (single-use state bound to the starting browser).
    ("GET", f"{_V2}/oauth/providers"): "read",
    ("GET", f"{_V2}/oauth/apps"): "read",
    ("POST", f"{_V2}/oauth/apps"): "admin",
    ("PUT", f"{_V2}/oauth/apps/{{app_id}}"): "admin",
    ("DELETE", f"{_V2}/oauth/apps/{{app_id}}"): "admin",
    ("GET", f"{_V2}/oauth/connections"): "build",
    ("POST", f"{_V2}/oauth/connections/start"): "build",
    ("POST", f"{_V2}/oauth/connections/{{conn_id}}/reauthorize"): "build",
    ("POST", f"{_V2}/oauth/connections/{{conn_id}}/disconnect"): "build",
    ("PUT", f"{_V2}/oauth/connections/{{conn_id}}/sharing"): "admin",
    ("GET", f"{_V2}/oauth/callback"): "public",
    # ------------------------------------------------------------------ 5.2 remote approvals (docs/evidence/5.2.md)
    # slack_signed: no session / CSRF (Slack cannot send them); the HANDLER verifies the v0 signature, the 5-minute
    # window and the replay cache before anything else. Explicit entry, never "public" (test_remote_approvals_5_2).
    ("POST", f"{_V2}/integrations/slack/interactions"): "slack_signed",
    ("POST", f"{_V2}/integrations/slack/interactions/{{workspace_id}}"): "slack_signed",  # 6.5
    ("GET", f"{_V2}/integrations/slack/config"): "admin",
    ("PUT", f"{_V2}/integrations/slack/config"): "admin",
    ("GET", f"{_V2}/integrations/slack/links"): "self",
    ("POST", f"{_V2}/integrations/slack/links/start"): "self",
    ("DELETE", f"{_V2}/integrations/slack/links/{{lid}}"): "self",
    ("GET", f"{_V2}/integrations/slack/links/all"): "admin",
    ("POST", f"{_V2}/integrations/slack/links"): "admin",
    ("GET", f"{_V2}/flows/{{flow_id}}/approval-settings"): "read",
    ("PUT", f"{_V2}/flows/{{flow_id}}/approval-settings"): "build",
    ("GET", f"{_V2}/flows/{{flow_id}}/runs/{{run_id}}/approval-requests"): "read",
    ("POST", f"{_V2}/approvals/email/open"): "approve",
    ("POST", f"{_V2}/approvals/email/decide"): "approve",
    # ------------------------------------------------------------------ 5.3 packs v2 (docs/evidence/5.3.md)
    # build = drafts only; the service additionally requires admin for unknown/unsigned packs and for uninstalling
    # approved policy. Policy proposals and the publisher trust store are admin only.
    ("GET", f"{_V2}/packs"): "read",
    ("GET", f"{_V2}/packs/official"): "read",
    ("POST", f"{_V2}/packs/official/{{pack_id}}/preview"): "build",
    ("POST", f"{_V2}/packs/official/{{pack_id}}/install"): "build",
    ("POST", f"{_V2}/packs/preview"): "build",
    ("POST", f"{_V2}/packs/install"): "build",
    ("POST", f"{_V2}/packs/export"): "build",
    ("POST", f"{_V2}/packs/import-skill"): "build",
    ("GET", f"{_V2}/packs/{{pack_id}}"): "read",
    ("POST", f"{_V2}/packs/{{pack_id}}/upgrade-preview"): "build",
    ("POST", f"{_V2}/packs/{{pack_id}}/upgrade"): "build",
    ("GET", f"{_V2}/packs/{{pack_id}}/uninstall-preview"): "read",
    ("DELETE", f"{_V2}/packs/{{pack_id}}"): "build",
    ("GET", f"{_V2}/packs/{{pack_id}}/models"): "read",
    ("POST", f"{_V2}/packs/{{pack_id}}/setup"): "build",
    ("POST", f"{_V2}/packs/{{pack_id}}/tests"): "build",
    ("GET", f"{_V2}/pack-policy"): "read",
    ("POST", f"{_V2}/pack-policy/{{entry_id}}/approve"): "admin",
    ("POST", f"{_V2}/pack-policy/{{entry_id}}/reject"): "admin",
    ("GET", f"{_V2}/pack-trust"): "read",
    ("POST", f"{_V2}/pack-trust"): "admin",
    ("DELETE", f"{_V2}/pack-trust/{{fingerprint}}"): "admin",
    ("GET", f"{_V2}/prompt-templates"): "read",
    # ------------------------------------------------------------------ 6.3 compliance (admin only)
    ("GET", f"{_V2}/compliance/data-map"): "admin",
    ("GET", f"{_V2}/compliance/data-map/export"): "admin",
    ("GET", f"{_V2}/compliance/report"): "admin",
    ("GET", f"{_V2}/compliance/retention"): "admin",
    ("PUT", f"{_V2}/compliance/retention"): "admin",
    ("POST", f"{_V2}/compliance/retention/run"): "admin",
    ("POST", f"{_V2}/compliance/erasure/preview"): "admin",
    ("POST", f"{_V2}/compliance/erasure/execute"): "admin",
    # 6.5 workspaces: own memberships + explicit switch (self), members of the current workspace (its admins),
    # instance workspaces and the instance audit chain (super_admin: browser session of a flagged user only)
    ("GET", f"{_V2}/workspaces"): "self",
    ("POST", f"{_V2}/auth/workspace"): "self",
    ("GET", f"{_V2}/workspace/members"): "admin",
    ("PUT", f"{_V2}/workspace/members"): "admin",
    ("DELETE", f"{_V2}/workspace/members/{{user_id}}"): "admin",
    ("GET", f"{_V2}/super/workspaces"): "super_admin",
    ("POST", f"{_V2}/super/workspaces"): "super_admin",
    ("PUT", f"{_V2}/super/workspaces/{{workspace_id}}/status"): "super_admin",
    ("PUT", f"{_V2}/super/workspaces/{{workspace_id}}/members"): "super_admin",
    ("GET", f"{_V2}/super/audit"): "super_admin",
}


def permission_for(method: str, template: Optional[str]) -> Optional[str]:
    """The capability for this route, or None (= not declared: refused for everyone)."""
    if template is None:
        return None
    m = "GET" if method == "HEAD" else method
    return PERMISSIONS.get((m, template))
