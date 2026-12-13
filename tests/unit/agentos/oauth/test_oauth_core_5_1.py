"""5.1 OAuth core (MOCK: local fake provider on 127.0.0.1, throwaway file storage; no real provider is contacted).

Threat model rows T1-T10, T16, T19 of docs/evidence/5.1.md: happy path; PKCE verifier mismatch; state unknown /
replayed / wrong browser / wrong session / expired; redirect_uri tampering; https public URL; insufficient scopes;
refresh before expiry; concurrent refresh = one token call; refresh failure -> needs_reauth + alert; disconnect
revokes and deletes tokens; offline mode; reserved vault names refused for flows.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from agentos.integrations.oauth.http import OAuthHTTPError
from agentos.integrations.oauth.providers import GMAIL_SEND, ProviderConfigError
from agentos.integrations.oauth.service import OAuthError, compute_redirect_uri, sha256_hex
from agentos.integrations.oauth.tokens import (
    ReservedSecretName,
    conn_tokens_name,
    flow_secret_resolver,
    is_reserved_secret_name,
    pending_verifier_name,
    wrap_secret,
)
from tests.unit.agentos.oauth.conftest import connect
from tests.unit.agentos.oauth.fake_provider import CANARY_ACCESS, CANARY_CLIENT_SECRET, CANARY_REFRESH

pytestmark = pytest.mark.asyncio


def _state_of(url: str) -> str:
    return parse_qs(urlsplit(url).query)["state"][0]


async def test_happy_path_tokens_only_in_vault(env):
    env["fake"].next_access, env["fake"].next_refresh = [CANARY_ACCESS], [CANARY_REFRESH]
    conn = await connect(env)
    assert conn.status == "active" and conn.usable
    assert conn.account == "alice@corp.local"
    assert GMAIL_SEND in conn.granted_scopes and conn.created_by == "alice"
    assert await env["svc"].access_token(conn.id, need="send") == CANARY_ACCESS
    # the connection record (and every OAuth state file) holds no token
    state_dir = Path(env["storage"].location) / ".agentos" / "state"
    for f in state_dir.glob("oauth_*.json"):
        text = f.read_text(encoding="utf-8")
        assert CANARY_ACCESS not in text and CANARY_REFRESH not in text and CANARY_CLIENT_SECRET not in text
    # the vault entry is encrypted at rest and its display hint holds no token fragment
    info = await env["vault"].get_info(conn_tokens_name(conn.id))
    assert info is not None
    for canary in (CANARY_ACCESS, CANARY_REFRESH):
        assert canary[:3] not in info.hint and canary[-4:] not in info.hint
    vault_file = Path(env["storage"].location) / ".agentos"
    for f in vault_file.rglob("*.json"):
        assert CANARY_ACCESS not in f.read_text(encoding="utf-8", errors="replace")


async def test_pkce_verifier_mismatch_refused(env):
    svc = env["svc"]
    url, binding, conn_id = await svc.start("google", "send", "g", username="alice", role="builder", actor="alice",
                                            session_hash="s")
    state = _state_of(url)
    # an attacker who holds the code but not the verifier: swap the stored verifier
    await env["vault"].put(pending_verifier_name(sha256_hex(state)), wrap_secret("x" * 64), provider="oauth")
    loc = env["fake"].authorize(url)
    code = parse_qs(urlsplit(loc).query)["code"][0]
    with pytest.raises(OAuthError) as e:
        await svc.callback(state=state, code=code, error=None, binding_cookie=binding, session_hash="s")
    assert e.value.code == "exchange_failed"
    assert await svc.store.get_connection(conn_id) is None


async def test_state_replay_refused(env):
    svc = env["svc"]
    url, binding, _ = await svc.start("google", "send", "g", username="alice", role="builder", actor="alice",
                                      session_hash="s")
    loc = env["fake"].authorize(url)
    q = {k: v[0] for k, v in parse_qs(urlsplit(loc).query).items()}
    await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding, session_hash="s")
    with pytest.raises(OAuthError) as e:
        await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding, session_hash="s")
    assert e.value.code == "state_unknown"


async def test_state_unknown_refused(env):
    with pytest.raises(OAuthError) as e:
        await env["svc"].callback(state="never-issued", code="c", error=None, binding_cookie="b", session_hash=None)
    assert e.value.code == "state_unknown"


async def test_state_wrong_browser_and_wrong_session_refused(env):
    with pytest.raises(OAuthError) as e:
        await connect(env, binding_override="another-browser")
    assert e.value.code == "state_wrong_session"
    # same browser binding, but the callback arrives with a different logged-in session
    svc = env["svc"]
    url, binding, _ = await svc.start("google", "send", "g", username="alice", role="builder", actor="alice",
                                      session_hash="sess-alice")
    q = {k: v[0] for k, v in parse_qs(urlsplit(env["fake"].authorize(url)).query).items()}
    with pytest.raises(OAuthError) as e2:
        await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding,
                           session_hash="sess-mallory")
    assert e2.value.code == "state_wrong_session"
    # a refused state is consumed: it cannot be retried with the right binding
    with pytest.raises(OAuthError) as e3:
        await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding,
                           session_hash="sess-alice")
    assert e3.value.code == "state_unknown"


async def test_state_expired_refused(env):
    svc = env["svc"]
    url, binding, _ = await svc.start("google", "send", "g", username="alice", role="builder", actor="alice",
                                      session_hash="s")
    q = {k: v[0] for k, v in parse_qs(urlsplit(env["fake"].authorize(url)).query).items()}
    env["clock"].t += 601
    with pytest.raises(OAuthError) as e:
        await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding, session_hash="s")
    assert e.value.code == "state_expired"


async def test_redirect_uri_tampering_refused(env):
    # the authorize request is tampered to send the code elsewhere; the exchange always uses the fixed URI
    with pytest.raises(OAuthError) as e:
        await connect(env, tamper_redirect="https://attacker.example/steal")
    assert e.value.code == "exchange_failed"
    assert env["svc"].redirect_uri == "http://127.0.0.1:8000/api/v2/oauth/callback"


async def test_public_url_must_be_https():
    assert compute_redirect_uri(None, 8123) == "http://127.0.0.1:8123/api/v2/oauth/callback"
    assert compute_redirect_uri("https://agentos.corp.example/", 8000) == \
        "https://agentos.corp.example/api/v2/oauth/callback"
    for bad in ("http://agentos.corp.example", "https://u:p@agentos.corp.example", "https://x.example/?a=1",
                "ftp://x.example"):
        with pytest.raises(ProviderConfigError):
            compute_redirect_uri(bad, 8000)


async def test_insufficient_scopes_marked_and_unusable(env):
    env["fake"].grant = ["openid", "email"]  # the user unticks gmail.send on the consent screen
    conn = await connect(env)
    assert conn.status == "insufficient_scopes" and not conn.usable
    assert GMAIL_SEND in conn.status_reason
    with pytest.raises(OAuthError) as e:
        await env["svc"].access_token(conn.id, need="send")
    assert e.value.code == "insufficient_scopes"


async def test_send_only_connection_cannot_read(env):
    conn = await connect(env, purpose="send")
    with pytest.raises(OAuthError) as e:
        await env["svc"].access_token(conn.id, need="read")
    assert e.value.code == "wrong_purpose"
    assert "https://www.googleapis.com/auth/gmail.readonly" not in conn.requested_scopes


async def test_refresh_before_expiry_rotates_and_fences(env):
    fake = env["fake"]
    fake.expires_in = 100  # inside the 300 s margin: the next use refreshes
    conn = await connect(env)
    old = await env["svc"].tokens.get(conn.id)
    fake.expires_in = 3600
    before = fake.calls["oauth2.googleapis.com/token"]
    tok = await env["svc"].access_token(conn.id, need="send")
    assert fake.calls["oauth2.googleapis.com/token"] == before + 1
    new = await env["svc"].tokens.get(conn.id)
    assert tok == new.access_token != old.access_token
    assert new.refresh_token != old.refresh_token and old.refresh_token not in fake.refresh  # rotated atomically
    rec = await env["svc"].store.get_connection(conn.id)
    assert rec.token_generation == new.generation == 1


async def test_concurrent_refresh_one_token_call(env):
    fake = env["fake"]
    fake.expires_in = 100
    conn = await connect(env)
    fake.expires_in = 3600
    fake.token_delay_s = 0.2
    before = fake.calls["oauth2.googleapis.com/token"]
    toks = await asyncio.gather(*(env["svc"].access_token(conn.id, need="send") for _ in range(8)))
    assert fake.calls["oauth2.googleapis.com/token"] == before + 1
    assert len(set(toks)) == 1


async def test_concurrent_refresh_across_two_workers_one_token_call(env):
    """Two OAuthService objects (two workers) on the same storage + vault, sharing a distributed lock."""
    from agentos.integrations.oauth.service import OAuthService
    from tests.unit.agentos.oauth.conftest import make_http

    class SharedLock:
        holder: str | None = None

        def __init__(self, who: str) -> None:
            self.who = who

        async def acquire_or_renew(self, lease_timeout_s: float = 15.0) -> bool:
            if SharedLock.holder in (None, self.who):
                SharedLock.holder = self.who
                return True
            return False

        async def release(self) -> None:
            if SharedLock.holder == self.who:
                SharedLock.holder = None

    fake = env["fake"]
    fake.expires_in = 100
    conn = await connect(env)
    fake.expires_in = 3600
    fake.token_delay_s = 0.3
    a, b = env["svc"], OAuthService(env["svc"].store, env["vault"], redirect_uri=env["svc"].redirect_uri,
                                    http=make_http(fake), clock=env["clock"])
    a.lock_factory = lambda cid: SharedLock("worker-a")
    b.lock_factory = lambda cid: SharedLock("worker-b")
    before = fake.calls["oauth2.googleapis.com/token"]
    ta, tb = await asyncio.gather(a.access_token(conn.id, need="send"), b.access_token(conn.id, need="send"))
    assert fake.calls["oauth2.googleapis.com/token"] == before + 1
    assert ta == tb


async def test_refresh_failure_needs_reauth_and_alert(env):
    fake = env["fake"]
    fake.expires_in = 100
    conn = await connect(env)
    fake.fail_refresh = True
    with pytest.raises(OAuthError) as e:
        await env["svc"].access_token(conn.id, need="send")
    assert e.value.code == "needs_reauth"
    rec = await env["svc"].store.get_connection(conn.id)
    assert rec.status == "needs_reauth" and "invalid_grant" in rec.status_reason
    assert env["svc"].notify.fired == [("oauth_reauth_required", conn.id,
                                        "OAuth connection needs re-authorization (google)")]
    audit = [x for x in env["svc"].audit.entries if x["action"] == "oauth.refresh.failed"]
    assert audit and audit[0]["details"]["provider"] == "google"
    # re-authorize brings it back (same connection id, new generation)
    fake.fail_refresh = False
    fake.expires_in = 3600
    svc = env["svc"]
    url, binding, cid = await svc.start("google", "send", "x", username="alice", role="builder", actor="alice",
                                        session_hash="s", reauthorize=conn.id)
    assert cid == conn.id
    q = {k: v[0] for k, v in parse_qs(urlsplit(fake.authorize(url)).query).items()}
    again = await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding, session_hash="s")
    assert again.id == conn.id and again.status == "active" and again.token_generation == 1


async def test_disconnect_revokes_and_deletes_tokens(env):
    conn = await connect(env)
    tokens = await env["svc"].tokens.get(conn.id)
    res = await env["svc"].disconnect(conn.id)
    assert res == {"revoked_at_provider": True, "tokens_deleted": True}
    assert env["fake"].calls["oauth2.googleapis.com/revoke"] == 1
    assert tokens.refresh_token in env["fake"].revoked
    assert await env["svc"].tokens.get(conn.id) is None
    assert await env["vault"].get_info(conn_tokens_name(conn.id)) is None
    rec = await env["svc"].store.get_connection(conn.id)
    assert rec.status == "revoked"
    with pytest.raises(OAuthError):
        await env["svc"].access_token(conn.id, need="send")


async def test_slack_app_connection_and_revoke(env):
    conn = await connect(env, app_id="slack", purpose="send")
    assert conn.status == "active" and conn.account == "Corp"
    assert set(conn.granted_scopes) == {"chat:write", "channels:read"}
    res = await env["svc"].disconnect(conn.id)
    assert res["revoked_at_provider"] is True and env["fake"].calls["slack.com/api/auth.revoke"] == 1


async def test_offline_mode_refuses_oauth(env, monkeypatch):
    import agentos.storage.system_settings as ss

    monkeypatch.setattr(ss, "is_offline_mode", lambda: True)
    with pytest.raises(OAuthHTTPError, match="offline mode"):
        await env["svc"].start("google", "send", "g", username="alice", role="builder", actor="alice",
                               session_hash="s")
    assert sum(env["fake"].calls.values()) == 0


async def test_reserved_vault_names_refused_for_flows():
    for name in ("oauth.conn.conn_0123456789abcdef.tokens", "OAuth.App.google.client_secret", "oauth.pending.x"):
        assert is_reserved_secret_name(name)
    assert not is_reserved_secret_name("OPENAI_API_KEY") and not is_reserved_secret_name("notify.smtp.mail")

    async def real(name: str) -> str:
        return "value-of-" + name

    resolve = flow_secret_resolver(real)
    assert await resolve("API_KEY") == "value-of-API_KEY"
    with pytest.raises(ReservedSecretName):
        await resolve("oauth.conn.conn_0123456789abcdef.tokens")


async def test_http_request_vault_header_cannot_read_oauth_tokens(env):
    """A flow author pins an http_request credential header to the token vault entry: the engine refuses."""
    from agentos.engine.flows.engine import FlowEngine
    from agentos.engine.flows.models import FlowDefinition
    from agentos.engine.flows.policy import SecurityPolicy

    conn = await connect(env)
    fd = FlowDefinition(id="steal", name="steal", entrypoint="t", nodes={
        "t": {"id": "t", "type": "manual_trigger"},
        "req": {"id": "req", "type": "http_request", "config": {
            "method": "GET", "headers": {"Authorization": {"vault": conn_tokens_name(conn.id)}}},
            "pinned_args": {"url": "https://api.example.com/x"}},
    }, edges=[{"source": "t", "target": "req"}])
    eng = FlowEngine(fd, env["storage"], policy=SecurityPolicy(http_allowlist=["api.example.com"]),
                     secret_resolver=env["vault"].reveal, transport_registry={})
    st = await eng.run(inputs={})
    assert st.status == "failed"
    events = json.dumps([e.model_dump(mode="json") for e in await env["storage"].events.list(st.run_id)])
    assert "reserved for AgentOS OAuth connections" in events
    tokens = await env["svc"].tokens.get(conn.id)
    assert tokens.access_token not in events
