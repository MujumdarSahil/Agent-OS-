"""
Aggregated v2 API Router for AgentOS.
"""

from __future__ import annotations

from fastapi import APIRouter

from agentos_server.routes_v2.access import router as access_router
from agentos_server.routes_v2.sso import router as sso_router  # 6.4: SSO config, OIDC + SAML flows, SCIM tokens
from agentos_server.routes_v2.scim import router as scim_router  # 6.4: SCIM 2.0 Users / Groups (scim_bearer)
from agentos_server.routes_v2.agents import router as agents_router
from agentos_server.routes_v2.approvals import router as approvals_router
from agentos_server.routes_v2.attack_test import router as attack_test_router
from agentos_server.routes_v2.audit import router as audit_router
from agentos_server.routes_v2.builder import router as builder_router
from agentos_server.routes_v2.compliance import router as compliance_router
from agentos_server.routes_v2.workspaces import router as workspaces_router
from agentos_server.routes_v2.kms import router as kms_router
from agentos_server.routes_v2.environments import router as environments_router
from agentos_server.routes_v2.flow_tests import router as flow_tests_router
from agentos_server.routes_v2.flow_tests import summary_router as flow_tests_summary_router
from agentos_server.routes_v2.flows import router as flows_router
from agentos_server.routes_v2.knowledge import router as knowledge_router
from agentos_server.routes_v2.mcp_servers import router as mcp_servers_router
from agentos_server.routes_v2.node_specs import router as node_specs_router
from agentos_server.routes_v2.notify import router as notify_router
from agentos_server.routes_v2.oauth import router as oauth_router
from agentos_server.routes_v2.onboarding import router as onboarding_router
from agentos_server.routes_v2.preferences import router as preferences_router
from agentos_server.routes_v2.company_rules import router as company_rules_router
from agentos_server.routes_v2.pii import router as pii_router
from agentos_server.routes_v2.overview import router as overview_router
from agentos_server.routes_v2.packs import router as packs_router
from agentos_server.routes_v2.providers import router as providers_router
from agentos_server.routes_v2.review import router as review_router
from agentos_server.routes_v2.sandbox import router as sandbox_router
from agentos_server.routes_v2.schedules import router as schedules_router
from agentos_server.routes_v2.squads import router as squads_router
from agentos_server.routes_v2.system import router as system_router
from agentos_server.routes_v2.tools import router as tools_router
from agentos_server.routes_v2.usage import router as usage_router
from agentos_server.routes_v2.vault import router as vault_router
from agentos_server.routes_v2.webhooks import router as webhooks_router

router = APIRouter()

router.include_router(agents_router)
router.include_router(builder_router)  # 4.0: POST /flows/generate and /flows/check (never save or publish)
router.include_router(attack_test_router)  # 4.1: POST /flows/{flow_id}/attack-test (fake sinks, MOCK model only)
router.include_router(flow_tests_router)  # 4.2: /flows/{flow_id}/tests... (fake sinks and fixtures only)
router.include_router(flow_tests_summary_router)  # 4.2: GET /flow-tests/summary (flow card pass rates)
# 4.3: before flows_router so /flows/{id}/versions/summary is not taken by /flows/{id}/versions/{version}
router.include_router(environments_router)
router.include_router(approvals_router)  # 5.2: Slack interactions, identity links, approval settings, email page
router.include_router(flows_router)
router.include_router(squads_router)
router.include_router(tools_router)
router.include_router(mcp_servers_router)
router.include_router(vault_router)
router.include_router(providers_router)
router.include_router(system_router)
router.include_router(webhooks_router)
router.include_router(schedules_router)
router.include_router(node_specs_router)
router.include_router(overview_router)
router.include_router(audit_router)
router.include_router(usage_router)
router.include_router(notify_router)
router.include_router(access_router)  # 3.4: auth, users, API tokens, legacy token
router.include_router(sso_router)  # 6.4: SSO config, OIDC + SAML browser flows, SCIM tokens
router.include_router(scim_router)  # 6.4: SCIM 2.0 for the IdP
router.include_router(sandbox_router)  # 3.5: sandbox status and admin settings
router.include_router(review_router)  # 3.6a: review queue, sampling, and export
router.include_router(knowledge_router)  # 4.5: knowledge bases (documents, search, quarantine)
router.include_router(oauth_router)  # 5.1: OAuth provider apps, connections, callback
router.include_router(packs_router)  # 5.3: packs v2, pack policy proposals, trust store, templates
router.include_router(onboarding_router)  # 5.7b: GET/PUT /me/onboarding (own first-run checklist progress)
router.include_router(preferences_router)  # UI themes: GET/PUT /me/preferences (own theme and effects level)
router.include_router(company_rules_router)  # 6.1: company rules (versioned, audited, two-admin option)
router.include_router(pii_router)  # 6.2: PII policy (read) and audited admin token reveal
router.include_router(compliance_router)  # 6.3: compliance data map, report, retention, erasure (admin only)
router.include_router(workspaces_router)  # 6.5: memberships, workspace switch, super-admin workspaces
router.include_router(kms_router)  # 6.6a: key management status and rotation
