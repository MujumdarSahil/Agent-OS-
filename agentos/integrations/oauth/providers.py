"""5.1 provider definitions (docs/evidence/5.1.md D4, docs/INTEGRATIONS.md).

Each purpose has the scopes we REQUEST (identity scopes included) and the scopes we REQUIRE back in the token
response (API scopes only; providers echo identity scopes inconsistently). Minimal scopes only: Gmail send and read
are separate purposes, so a send-only connection never gets read access.

Endpoints are the real provider URLs. Tests never reach them: the OAuthService ``endpoint_rewrite`` hook (set only
by tests on the service object, never from config or the environment) maps ``https://<host>/<path>`` to the local
fake provider at ``http://127.0.0.1:<port>/<host>/<path>``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from agentos.integrations.oauth.models import OAuthApp

GMAIL_SEND = "https://www.googleapis.com/auth/gmail.send"
GMAIL_READ = "https://www.googleapis.com/auth/gmail.readonly"


@dataclass(frozen=True)
class PurposeScopes:
    request: tuple[str, ...]
    required: tuple[str, ...]


@dataclass(frozen=True)
class ProviderDef:
    name: str
    title: str
    authorize_url: str
    token_url: str
    revoke_url: Optional[str]
    userinfo_url: Optional[str]
    purposes: dict[str, PurposeScopes]
    scope_separator: str = " "
    supports_refresh: bool = True
    extra_authorize_params: dict[str, str] = field(default_factory=dict)
    hosts: tuple[str, ...] = ()
    # 5.2: OpenID Connect "Sign in with ..." endpoints (purpose "identity": link a user, keep no token)
    identity_authorize_url: Optional[str] = None
    identity_token_url: Optional[str] = None
    identity_userinfo_url: Optional[str] = None


GOOGLE = ProviderDef(
    name="google", title="Google (Gmail)",
    authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
    token_url="https://oauth2.googleapis.com/token",
    revoke_url="https://oauth2.googleapis.com/revoke",
    userinfo_url="https://openidconnect.googleapis.com/v1/userinfo",
    purposes={
        "send": PurposeScopes(("openid", "email", GMAIL_SEND), (GMAIL_SEND,)),
        "read": PurposeScopes(("openid", "email", GMAIL_READ), (GMAIL_READ,)),
        "send+read": PurposeScopes(("openid", "email", GMAIL_SEND, GMAIL_READ), (GMAIL_SEND, GMAIL_READ)),
    },
    # refresh token on first consent; never "include_granted_scopes" (no silent scope accumulation)
    extra_authorize_params={"access_type": "offline", "prompt": "consent"},
    hosts=("accounts.google.com", "oauth2.googleapis.com", "openidconnect.googleapis.com", "gmail.googleapis.com"),
)

SLACK = ProviderDef(
    name="slack", title="Slack app",
    authorize_url="https://slack.com/oauth/v2/authorize",
    token_url="https://slack.com/api/oauth.v2.access",
    revoke_url="https://slack.com/api/auth.revoke",
    userinfo_url=None,  # the workspace comes from the token response (team.name)
    purposes={"send": PurposeScopes(("chat:write", "channels:read"), ("chat:write", "channels:read")),
              "identity": PurposeScopes(("openid",), ("openid",))},  # 5.2: Sign in with Slack (linking only)
    scope_separator=",",
    supports_refresh=True,  # only when the Slack app has token rotation enabled; otherwise no expiry
    hosts=("slack.com",),
    identity_authorize_url="https://slack.com/openid/connect/authorize",
    identity_token_url="https://slack.com/api/openid.connect.token",
    identity_userinfo_url="https://slack.com/api/openid.connect.userInfo",
)

GITHUB = ProviderDef(
    name="github", title="GitHub",
    authorize_url="https://github.com/login/oauth/authorize",
    token_url="https://github.com/login/oauth/access_token",
    revoke_url="https://api.github.com/applications/{client_id}/grant",
    userinfo_url="https://api.github.com/user",
    purposes={"api": PurposeScopes(("public_repo",), ("public_repo",))},  # "repo" when the admin chooses it
    scope_separator=" ",
    supports_refresh=True,  # GitHub App user tokens expire and refresh; OAuth-app tokens do not expire
    hosts=("github.com", "api.github.com"),
)


def microsoft(tenant: str) -> ProviderDef:
    base = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0"
    return ProviderDef(
        name="microsoft", title="Microsoft 365 (Outlook)",
        authorize_url=f"{base}/authorize",
        token_url=f"{base}/token",
        revoke_url=None,  # Entra ID has no per-token revocation endpoint (docs/INTEGRATIONS.md)
        userinfo_url="https://graph.microsoft.com/v1.0/me",
        purposes={
            "send": PurposeScopes(("offline_access", "User.Read", "Mail.Send"), ("Mail.Send",)),
            "read": PurposeScopes(("offline_access", "User.Read", "Mail.Read"), ("Mail.Read",)),
            "send+read": PurposeScopes(("offline_access", "User.Read", "Mail.Send", "Mail.Read"),
                                       ("Mail.Send", "Mail.Read")),
        },
        hosts=("login.microsoftonline.com", "graph.microsoft.com"),
    )


class ProviderConfigError(ValueError):
    """The provider app cannot be used as configured (AgentOS-written, safe to show)."""


def provider_for(app: OAuthApp) -> ProviderDef:
    if app.provider == "google":
        return GOOGLE
    if app.provider == "slack":
        return SLACK
    if app.provider == "github":
        scope = app.github_scope
        return ProviderDef(**{**GITHUB.__dict__, "purposes": {"api": PurposeScopes((scope,), (scope,))}})
    if app.provider == "microsoft":
        if not app.tenant:
            raise ProviderConfigError("a Microsoft provider app needs a tenant (id or domain); "
                                      "'common' only if the admin chooses it explicitly")
        return microsoft(app.tenant)
    if app.provider == "generic":
        if app.custom is None:
            raise ProviderConfigError("a generic provider app needs authorize and token URLs")
        scopes = tuple(app.custom_scopes)
        return ProviderDef(
            name="generic", title=app.display_name or app.id,
            authorize_url=app.custom.authorize_url, token_url=app.custom.token_url,
            revoke_url=app.custom.revoke_url, userinfo_url=app.custom.userinfo_url,
            purposes={"api": PurposeScopes(scopes, scopes)},
        )
    raise ProviderConfigError(f"unknown provider {app.provider!r}")


def scopes_for(app: OAuthApp, purpose: str) -> PurposeScopes:
    p = provider_for(app)
    if purpose not in p.purposes:
        raise ProviderConfigError(f"{p.title} connections support: {', '.join(sorted(p.purposes))}")
    return p.purposes[purpose]


def parse_granted(provider: str, raw: object) -> list[str]:
    """Scopes from a token response ``scope`` field (space- or comma-separated)."""
    if isinstance(raw, list):
        parts = [str(x) for x in raw]
    else:
        parts = str(raw or "").replace(",", " ").split()
    return [p for p in dict.fromkeys(parts) if p]


def missing_scopes(required: tuple[str, ...], granted: list[str]) -> list[str]:
    have = {g.lower() for g in granted}
    return [r for r in required if r.lower() not in have]
