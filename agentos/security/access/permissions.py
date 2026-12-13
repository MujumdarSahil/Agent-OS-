"""Roles and capabilities for 3.4 (deny by default). Design: docs/evidence/3.4.md, "Roles and permission matrix".

Every /api route declares exactly one capability (agentos_server/permissions_table.py). A principal may use a
route only if its role grants that capability. ``public`` needs no login; ``self`` needs any logged-in user.
"""

from __future__ import annotations

from typing import Any, Optional

ROLES = ("viewer", "approver", "builder", "admin")
# 5.2: slack_signed = no AgentOS principal at the middleware; the route handler MUST verify the Slack signature
# 6.4: scim_bearer = no AgentOS principal; the handler MUST check a SCIM bearer token (hashed, revocable).
#      saml_signed = no AgentOS principal; the handler MUST verify a signed SAML response for a pending request.
# 6.5: instance_admin = admin role IN workspace "default" (users, SSO/SCIM, legacy token, sandbox, system settings:
#      instance-wide state). super_admin = the user's super-admin flag, browser session only (workspaces themselves);
#      no role grants it, and it grants no data access inside any workspace.
CAPABILITIES = ("public", "slack_signed", "scim_bearer", "saml_signed", "self", "read", "review", "approve", "build",
                "admin", "instance_admin", "super_admin")
HANDLER_VERIFIED = ("slack_signed", "scim_bearer", "saml_signed")

ROLE_CAPABILITIES: dict[str, frozenset[str]] = {
    "viewer": frozenset({"self", "read"}),
    "approver": frozenset({"self", "read", "review", "approve"}),
    "builder": frozenset({"self", "read", "review", "build"}),
    "admin": frozenset({"self", "read", "review", "approve", "build", "admin", "instance_admin"}),
}

ROLE_DESCRIPTIONS = {
    "viewer": "Read dashboards, flows, runs (with labelled values), metrics and alerts. No secrets, no audit export.",
    "approver": "Viewer, plus approve or reject runs waiting for approval.",
    "builder": "Viewer, plus create and edit flows, agents, squads and triggers, start runs and publish.",
    "admin": "Everything: models and keys, vault, MCP servers, notifications, alerts, budgets, policies, users, audit.",
}


def allows(role: Optional[str], capability: Optional[str]) -> bool:
    """True if a principal with ``role`` may use a route that needs ``capability`` (unknown -> False)."""
    if capability == "public" or capability in HANDLER_VERIFIED:
        return True
    if role is None or capability is None:
        return False
    return capability in ROLE_CAPABILITIES.get(role, frozenset())


def principal_allows(principal: Any, capability: Optional[str]) -> bool:
    """6.5: ``allows`` plus the workspace rules. instance_admin: admin in "default" only (a workspace admin of "acme"
    never manages instance-wide users or SSO). super_admin: a browser session of a flagged user. self: any logged-in
    user, even one with no membership left (logout, profile, switch workspace)."""
    if capability == "public" or capability in HANDLER_VERIFIED:
        return True
    if principal is None or capability is None:
        return False
    if capability == "super_admin":
        return getattr(principal, "kind", None) == "session" and bool(getattr(principal, "super_admin", False))
    if capability == "self":
        return principal.role is not None or getattr(principal, "user_id", None) is not None
    if capability == "instance_admin":
        return getattr(principal, "workspace_id", None) == "default" and allows(principal.role, "instance_admin")
    return allows(principal.role, capability)


def capabilities_of(role: Optional[str]) -> list[str]:
    return sorted(ROLE_CAPABILITIES.get(role or "", frozenset()))
