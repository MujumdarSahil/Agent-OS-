"""5.1 follow-up (MOCK: local fake provider, throwaway file storage): token refresh races.

The fake provider rotates refresh tokens (the old one is refused with invalid_grant after first use), like Microsoft
and Slack with rotation on. Before the fix, two workers refreshing one connection without a shared lock (or after the
lock lease expired) left it "needs re-authorization" and fired an alert although the other worker had refreshed it.
docs/evidence/5.1-mongo-live.md, finding 1.
"""

from __future__ import annotations

import asyncio

import pytest

from agentos.oauth import service as service_mod
from agentos.oauth.service import OAuthError, OAuthService
from agentos.tests.oauth.conftest import FakeAudit, FakeNotify, connect, make_http

pytestmark = pytest.mark.asyncio
TOKEN_PATH = "oauth2.googleapis.com/token"


class ScriptedLock:
    """A distributed lock that grants the first ``grant`` acquire/renew calls, then reports the lease lost."""

    def __init__(self, grant: int = 10_000) -> None:
        self.grant = grant
        self.calls = 0
        self.released = False

    async def acquire_or_renew(self, lease_timeout_s: float = 15.0) -> bool:
        self.calls += 1
        return self.calls <= self.grant

    async def release(self) -> None:
        self.released = True


def _worker_b(env) -> OAuthService:
    return OAuthService(env["svc"].store, env["vault"], redirect_uri=env["svc"].redirect_uri,
                        http=make_http(env["fake"]), notify=FakeNotify(), audit=FakeAudit(), clock=env["clock"])


async def _expiring_connection(env):
    env["fake"].expires_in = 100  # inside the 300 s margin: the next use refreshes
    conn = await connect(env)
    env["fake"].expires_in = 3600
    return conn


def _failed(svc) -> list:
    return [e for e in svc.audit.entries if e["action"] == "oauth.refresh.failed"]


async def test_two_workers_without_lock_keep_the_connection_active(env):
    """Both workers send the same refresh token; the provider refuses the second; the loser adopts the winner's."""
    conn = await _expiring_connection(env)
    old = await env["svc"].tokens.get(conn.id)
    env["fake"].token_delay_s = 0.3
    a, b = env["svc"], _worker_b(env)
    assert a.lock_factory is None and b.lock_factory is None
    before = env["fake"].calls[TOKEN_PATH]
    ta, tb = await asyncio.gather(a.access_token(conn.id, need="send"), b.access_token(conn.id, need="send"))
    assert env["fake"].calls[TOKEN_PATH] == before + 2  # the race really happened: one call was refused
    assert ta == tb != old.access_token
    rec = await a.store.get_connection(conn.id)
    assert rec.status == "active" and rec.token_generation == 1 and rec.status_reason == ""
    assert a.notify.fired == [] and b.notify.fired == []
    assert _failed(a) == [] and _failed(b) == []
    assert (await a.tokens.get(conn.id)).generation == 1


async def test_lease_is_renewed_while_the_provider_call_runs(env, monkeypatch):
    monkeypatch.setattr(service_mod, "LOCK_RENEW_EVERY_S", 0.05)
    conn = await _expiring_connection(env)
    env["fake"].token_delay_s = 0.4
    lock = ScriptedLock()
    env["svc"].lock_factory = lambda cid: lock
    await env["svc"].access_token(conn.id, need="send")
    assert lock.calls >= 3  # the acquire plus at least two renewals during the 0.4 s provider call
    assert lock.released


async def test_lost_lease_and_refused_refresh_does_not_mark_broken(env, monkeypatch):
    monkeypatch.setattr(service_mod, "LOCK_RENEW_EVERY_S", 0.05)
    monkeypatch.setattr(service_mod, "WINNER_WAIT_STEPS", 0)
    conn = await _expiring_connection(env)
    env["fake"].token_delay_s = 0.3
    env["fake"].fail_refresh = True
    env["svc"].lock_factory = lambda cid: ScriptedLock(grant=1)  # acquired, then taken by another worker
    with pytest.raises(OAuthError) as e:
        await env["svc"].access_token(conn.id, need="send")
    assert e.value.code == "refresh_busy"
    rec = await env["svc"].store.get_connection(conn.id)
    assert rec.status == "active" and rec.token_generation == 0
    assert env["svc"].notify.fired == [] and _failed(env["svc"]) == []


async def test_lost_lease_but_successful_refresh_still_stores_the_new_tokens(env, monkeypatch):
    """The provider already retired the old refresh token: dropping the new tokens would break the connection."""
    monkeypatch.setattr(service_mod, "LOCK_RENEW_EVERY_S", 0.05)
    conn = await _expiring_connection(env)
    old = await env["svc"].tokens.get(conn.id)
    env["fake"].token_delay_s = 0.3
    env["svc"].lock_factory = lambda cid: ScriptedLock(grant=1)
    tok = await env["svc"].access_token(conn.id, need="send")
    new = await env["svc"].tokens.get(conn.id)
    assert tok == new.access_token != old.access_token and new.generation == 1
    assert new.refresh_token in env["fake"].refresh and old.refresh_token not in env["fake"].refresh
    assert (await env["svc"].store.get_connection(conn.id)).token_generation == 1


async def test_needs_reauth_mark_is_fenced_by_generation(env):
    conn = await connect(env)
    svc = env["svc"]
    await svc.store.update_connection(conn.id, lambda c: c.model_copy(update={"token_generation": 1}))
    assert await svc._mark_needs_reauth(conn, "refresh refused (HTTP 400, invalid_grant)",
                                        expected_generation=0) is False
    rec = await svc.store.get_connection(conn.id)
    assert rec.status == "active" and rec.status_reason == ""
    assert svc.notify.fired == [] and _failed(svc) == []


async def test_late_winner_restores_a_connection_marked_by_a_loser(env):
    """A loser marked the connection before the winner's write landed; the winner's success proves the grant."""
    conn = await _expiring_connection(env)
    svc = env["svc"]
    assert await svc._mark_needs_reauth(conn, "refresh refused (HTTP 400, invalid_grant)",
                                        expected_generation=0) is True
    assert (await svc.store.get_connection(conn.id)).status == "needs_reauth"
    new = await svc.refresh(conn.id)  # the winner's in-flight refresh of generation 0
    rec = await svc.store.get_connection(conn.id)
    assert rec.status == "active" and rec.status_reason == "" and rec.token_generation == 1 == new.generation
    assert [e["details"]["generation"] for e in svc.audit.entries if e["action"] == "oauth.refresh.recovered"] == [1]
    assert await svc.access_token(conn.id, need="send") == new.access_token


async def test_genuine_refusal_still_needs_reauth_with_one_alert(env, monkeypatch):
    monkeypatch.setattr(service_mod, "WINNER_WAIT_STEPS", 0)
    conn = await _expiring_connection(env)
    env["fake"].fail_refresh = True
    env["svc"].lock_factory = lambda cid: ScriptedLock()
    with pytest.raises(OAuthError) as e:
        await env["svc"].access_token(conn.id, need="send")
    assert e.value.code == "needs_reauth"
    rec = await env["svc"].store.get_connection(conn.id)
    assert rec.status == "needs_reauth" and "invalid_grant" in rec.status_reason
    assert len(env["svc"].notify.fired) == 1 and len(_failed(env["svc"])) == 1
