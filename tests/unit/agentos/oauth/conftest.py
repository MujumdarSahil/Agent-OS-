"""5.1 OAuth test fixtures: a local fake provider and an OAuthService on throwaway file storage (MOCK; no network
except 127.0.0.1)."""

from __future__ import annotations

from typing import Any

import pytest
import pytest_asyncio

from agentos.integrations.oauth.http import OAuthHttp
from agentos.integrations.oauth.models import OAuthApp
from agentos.integrations.oauth.service import OAuthService
from agentos.integrations.oauth.store import oauth_store_for
from agentos.security.vault import MasterKey, Vault
from agentos.storage.file import open_file_storage
from tests.unit.agentos.oauth.fake_provider import CANARY_CLIENT_SECRET, FakeProvider

REDIRECT = "http://127.0.0.1:8000/api/v2/oauth/callback"


@pytest.fixture
def fake():
    f = FakeProvider().start()
    f.clients["google-client"] = CANARY_CLIENT_SECRET
    f.clients["slack-client"] = CANARY_CLIENT_SECRET
    f.clients["ms-client"] = CANARY_CLIENT_SECRET
    f.clients["gh-client"] = CANARY_CLIENT_SECRET
    f.clients["saas-client"] = CANARY_CLIENT_SECRET
    yield f
    f.stop()  # 5.1: every server a test starts is stopped


class Clock:
    def __init__(self, t: float = 1_800_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class FakeNotify:
    def __init__(self) -> None:
        self.fired: list[tuple[str, str, str]] = []

    async def fire(self, rule: str, target: str, *, reason: str, **_: Any) -> None:
        self.fired.append((rule, target, reason))


class FakeAudit:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    async def record(self, action: str, target_type: str, target_id: str, **kw: Any) -> dict[str, Any]:
        e = {"action": action, "target_type": target_type, "target_id": target_id, **kw}
        self.entries.append(e)
        return e


def make_http(fake: FakeProvider) -> OAuthHttp:
    return OAuthHttp(allowlist=["127.0.0.1"], rewrite=fake.rewrite)


@pytest_asyncio.fixture
async def env(tmp_path, fake):
    storage = open_file_storage(str(tmp_path / "proj"))
    vault = Vault(storage.credentials, MasterKey.generate())
    clock = Clock()
    import time as _t

    clock.t = _t.time()
    svc = OAuthService(oauth_store_for(storage), vault, redirect_uri=REDIRECT, http=make_http(fake),
                       notify=FakeNotify(), audit=FakeAudit(), clock=clock)
    for app_id, provider, cid in (("google", "google", "google-client"), ("slack", "slack", "slack-client")):
        await svc.save_app(OAuthApp(id=app_id, provider=provider, client_id=cid, created_by="admin"),
                           CANARY_CLIENT_SECRET, create=True)
    yield {"storage": storage, "vault": vault, "svc": svc, "fake": fake, "clock": clock}
    await storage.close()


async def connect(env: dict[str, Any], *, app_id: str = "google", purpose: str = "send", username: str = "alice",
                  role: str = "builder", session_hash: str = "sess-a", binding_override: str | None = None,
                  tamper_redirect: str | None = None) -> Any:
    """Full Authorization Code + PKCE round trip through the fake provider; returns the connection."""
    from urllib.parse import parse_qs, urlsplit

    svc = env["svc"]
    url, binding, _ = await svc.start(app_id, purpose, f"{app_id}-{purpose}", username=username, role=role,
                                      actor=username, session_hash=session_hash)
    loc = env["fake"].authorize(url, tamper_redirect=tamper_redirect)
    q = {k: v[0] for k, v in parse_qs(urlsplit(loc).query).items()}
    return await svc.callback(state=q.get("state"), code=q.get("code"), error=q.get("error"),
                              binding_cookie=binding_override or binding, session_hash=session_hash)
