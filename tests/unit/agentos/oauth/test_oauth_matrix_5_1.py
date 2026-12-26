"""5.1 Part B (B4): the A9 security matrix for EVERY provider (Google, Slack app, Microsoft 365, GitHub) against the
local fake provider (MOCK): happy path, PKCE verifier mismatch, state replay / wrong browser / expired, redirect_uri
tampering, insufficient scopes, refresh before expiry with a single token call under concurrency, refresh failure ->
needs_reauth + alert, disconnect deletes tokens (and revokes where the provider supports it). Microsoft specifics:
the tenant is mandatory ("common" only when typed explicitly) and Entra ID has no revocation endpoint."""

from __future__ import annotations

import asyncio
from urllib.parse import parse_qs, urlsplit

import pytest

from agentos.integrations.oauth.models import OAuthApp
from agentos.integrations.oauth.providers import ProviderConfigError
from agentos.integrations.oauth.service import OAuthError, sha256_hex
from agentos.integrations.oauth.tokens import TokenSet, pending_verifier_name, wrap_secret
from tests.unit.agentos.oauth.conftest import connect
from tests.unit.agentos.oauth.fake_provider import CANARY_CLIENT_SECRET

pytestmark = pytest.mark.asyncio

TENANT = "corp.onmicrosoft.com"
# provider app id -> (purpose, token endpoint key in fake.calls, revoke endpoint key or None)
PROVIDERS = {
    "google": ("send", "oauth2.googleapis.com/token", "oauth2.googleapis.com/revoke"),
    "slack": ("send", "slack.com/api/oauth.v2.access", "slack.com/api/auth.revoke"),
    "ms": ("send", f"login.microsoftonline.com/{TENANT}/oauth2/v2.0/token", None),
    "gh": ("api", "github.com/login/oauth/access_token", "api.github.com/applications/gh-client/grant"),
}


async def _apps(env) -> None:
    svc = env["svc"]
    await svc.save_app(OAuthApp(id="ms", provider="microsoft", client_id="ms-client", tenant=TENANT),
                       CANARY_CLIENT_SECRET, create=True)
    await svc.save_app(OAuthApp(id="gh", provider="github", client_id="gh-client"), CANARY_CLIENT_SECRET, create=True)


def _q(loc: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(loc).query).items()}


def _need(purpose: str) -> str:
    return "api" if purpose == "api" else "send"


@pytest.mark.parametrize("app_id", list(PROVIDERS))
async def test_happy_path_and_tokens_only_in_vault(env, app_id):
    await _apps(env)
    purpose = PROVIDERS[app_id][0]
    conn = await connect(env, app_id=app_id, purpose=purpose)
    assert conn.status == "active" and conn.usable and conn.account
    tok = await env["svc"].access_token(conn.id, need=_need(purpose))
    assert tok not in (await env["svc"].store.get_connection(conn.id)).model_dump_json()


@pytest.mark.parametrize("app_id", list(PROVIDERS))
async def test_pkce_mismatch_replay_wrong_browser_expired(env, app_id):
    await _apps(env)
    svc, fake, purpose = env["svc"], env["fake"], PROVIDERS[app_id][0]

    async def begin():
        url, binding, cid = await svc.start(app_id, purpose, "x", username="alice", role="builder", actor="alice",
                                            session_hash="s")
        return binding, cid, _q(fake.authorize(url))

    # PKCE verifier mismatch
    binding, cid, q = await begin()
    await env["vault"].put(pending_verifier_name(sha256_hex(q["state"])), wrap_secret("y" * 64), provider="oauth")
    with pytest.raises(OAuthError) as e:
        await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding, session_hash="s")
    assert e.value.code == "exchange_failed" and await svc.store.get_connection(cid) is None
    # wrong browser, then a replay with the right one
    binding, _, q = await begin()
    for cookie, code in (("other-browser", "state_wrong_session"), (binding, "state_unknown")):
        with pytest.raises(OAuthError) as e:
            await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=cookie, session_hash="s")
        assert e.value.code == code
    # expired
    binding, _, q = await begin()
    env["clock"].t += 601
    with pytest.raises(OAuthError) as e:
        await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding, session_hash="s")
    assert e.value.code == "state_expired"


@pytest.mark.parametrize("app_id", list(PROVIDERS))
async def test_redirect_tampering_and_insufficient_scopes(env, app_id):
    await _apps(env)
    purpose = PROVIDERS[app_id][0]
    with pytest.raises(OAuthError) as e:
        await connect(env, app_id=app_id, purpose=purpose, tamper_redirect="https://attacker.example/cb")
    assert e.value.code == "exchange_failed"
    env["fake"].grant = ["openid", "email", "offline_access", "User.Read"]  # identity only: API scopes unticked
    conn = await connect(env, app_id=app_id, purpose=purpose)
    assert conn.status == "insufficient_scopes"
    with pytest.raises(OAuthError):
        await env["svc"].access_token(conn.id, need=_need(purpose))


@pytest.mark.parametrize("app_id", list(PROVIDERS))
async def test_refresh_single_call_then_failure_needs_reauth(env, app_id):
    await _apps(env)
    fake, svc = env["fake"], env["svc"]
    purpose, token_key, _ = PROVIDERS[app_id]
    fake.expires_in = 100
    conn = await connect(env, app_id=app_id, purpose=purpose)
    fake.expires_in, fake.token_delay_s = 3600, 0.2
    before = fake.calls[token_key]
    toks = await asyncio.gather(*(svc.access_token(conn.id, need=_need(purpose)) for _ in range(6)))
    assert fake.calls[token_key] == before + 1 and len(set(toks)) == 1
    # expire it again, then the provider refuses the refresh
    cur = await svc.tokens.get(conn.id)
    await svc.tokens.put(conn.id, TokenSet(access_token=cur.access_token, refresh_token=cur.refresh_token,
                                           expires_at=env["clock"].t + 10, generation=cur.generation))
    fake.fail_refresh, fake.token_delay_s = True, 0.0
    with pytest.raises(OAuthError) as e:
        await svc.access_token(conn.id, need=_need(purpose))
    assert e.value.code == "needs_reauth"
    assert (await svc.store.get_connection(conn.id)).status == "needs_reauth"
    assert [f[0] for f in svc.notify.fired] == ["oauth_reauth_required"]


@pytest.mark.parametrize("app_id", list(PROVIDERS))
async def test_disconnect_deletes_tokens_and_revokes_where_supported(env, app_id):
    await _apps(env)
    purpose, _, revoke_key = PROVIDERS[app_id]
    conn = await connect(env, app_id=app_id, purpose=purpose)
    res = await env["svc"].disconnect(conn.id)
    assert res["tokens_deleted"] is True and await env["svc"].tokens.get(conn.id) is None
    if revoke_key is None:
        assert res["revoked_at_provider"] is None  # Entra ID: no per-token revocation endpoint (documented)
    else:
        assert res["revoked_at_provider"] is True and env["fake"].calls[revoke_key] == 1


async def test_microsoft_tenant_required_and_common_only_when_explicit(env):
    svc = env["svc"]
    with pytest.raises(ProviderConfigError, match="tenant"):
        await svc.save_app(OAuthApp(id="ms2", provider="microsoft", client_id="ms-client"), None, create=True)
    await svc.save_app(OAuthApp(id="ms3", provider="microsoft", client_id="ms-client", tenant="common"), None,
                       create=True)
    url, _, _ = await svc.start("ms3", "send", "x", username="a", role="builder", actor="a", session_hash=None)
    assert "/login.microsoftonline.com/common/oauth2/v2.0/authorize" in url
    await _apps(env)
    url, _, _ = await svc.start("ms", "read", "x", username="a", role="builder", actor="a", session_hash=None)
    scope = _q(url)["scope"].split()
    assert f"/login.microsoftonline.com/{TENANT}/" in url and "Mail.Read" in scope and "Mail.Send" not in scope


async def test_github_scope_is_admin_choice(env):
    svc = env["svc"]
    await svc.save_app(OAuthApp(id="ghp", provider="github", client_id="gh-client", github_scope="repo"),
                       CANARY_CLIENT_SECRET, create=True)
    await _apps(env)
    url_default, _, _ = await svc.start("gh", "api", "x", username="a", role="builder", actor="a", session_hash=None)
    url_repo, _, _ = await svc.start("ghp", "api", "x", username="a", role="builder", actor="a", session_hash=None)
    assert _q(url_default)["scope"] == "public_repo" and _q(url_repo)["scope"] == "repo"
