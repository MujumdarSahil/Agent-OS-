"""6.6-pre: explicit server mode (MOCK: real app on file storage; nothing leaves 127.0.0.1).

Covers docs/evidence/6.6-pre.md threats T1-T9: one exact host allowlist (Host, X-Forwarded-Host from trusted proxies,
WebSocket Origin, CSRF Origin), start-up refusals, Host-header poisoning, Secure cookies + HSTS, setup page, and an
end-to-end Slack interaction + OAuth callback through a fake reverse proxy.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, Optional
from urllib.parse import parse_qs, urlsplit

import pytest
from httpx import ASGITransport, AsyncClient

from agentos.security.access import passwords as pw
from agentos.core.server_mode import (
    ServerModeError,
    build_host_policy,
    enforce_server_mode,
    normalize_host,
    split_host_port,
)

PUBLIC = "agentos.example.test"
PUBLIC_URL = f"https://{PUBLIC}"
EXTRA = "hooks.example.test"
LEGACY = "test-token-server-mode-6-6pre"
PASSWORD = "copper-meadow-signal-77"
PROXY_IP = "10.9.8.7"

LOOKALIKES = [
    f"a.{PUBLIC}",                      # extra subdomain
    f"{PUBLIC}.evil.test",              # suffix
    f"evil{PUBLIC}",                    # prefix
    "xn--agents-0xa.example.test",      # punycode look-alike (agentös)
    "agentös.example.test",             # unicode homoglyph (normalizes to the punycode above, still different)
    "аgentos.example.test",             # Cyrillic а
    f"{PUBLIC}.",                       # trailing dot
    f"{PUBLIC}:8443",                   # port mismatch
    f"{PUBLIC}:0",                      # invalid port
    f"{PUBLIC}:443x",                   # malformed port
    f"user@{PUBLIC}",                   # userinfo
    f"{PUBLIC}%2e",                     # percent-encoding
    "agentos .example.test",            # inner space
    f"{PUBLIC}\\@evil.test",            # backslash
    f"{PUBLIC},evil.test",              # list
    "*.example.test",                   # wildcard
    "evil.test",
    "",
]


def policy(**extra: str):
    env = {"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_PUBLIC_HOSTS": EXTRA}
    env.update(extra)
    return build_host_policy(env)


# ------------------------------------------------------------------------------------------------ unit table


def test_local_mode_is_the_default_and_allows_only_loopback():
    p = build_host_policy({})
    assert p.mode == "local" and not p.server and p.allowed_hosts() == ["127.0.0.1", "localhost"]
    assert not p.allows_host(PUBLIC)  # the server-mode check is never used in local mode


def test_server_mode_allows_exactly_the_configured_hosts():
    p = policy()
    assert p.server and p.public_url == PUBLIC_URL and p.public_port == 443 and not p.problems
    assert p.allowed_hosts() == ["127.0.0.1", "localhost", PUBLIC, EXTRA]
    for ok in (PUBLIC, f"{PUBLIC}:443", PUBLIC.upper(), EXTRA, f"{EXTRA}:443", "localhost", "localhost:8000",
               "127.0.0.1:55555"):
        assert p.allows_host(ok), ok


@pytest.mark.parametrize("host", LOOKALIKES)
def test_lookalike_and_malformed_hosts_are_rejected(host):
    assert not policy().allows_host(host), host


def test_normalization_is_idna_and_lowercase():
    assert normalize_host("AgentOS.Example.Test") == PUBLIC
    assert normalize_host("agentös.example.test") == "xn--agents-0xa.example.test"
    assert normalize_host("bad..example.test") is None
    assert split_host_port("[::1]:8000") is None  # IPv6 literals are not served (unchanged)


def test_unicode_configured_host_matches_its_punycode_form():
    p = build_host_policy({"AGENTOS_PUBLIC_URL": "https://agentös.example.test"})
    assert p.public_host == "xn--agents-0xa.example.test"
    assert p.allows_host("xn--agents-0xa.example.test") and not p.allows_host("agentos.example.test")


def test_port_must_match_the_public_url_port():
    p = build_host_policy({"AGENTOS_PUBLIC_URL": f"https://{PUBLIC}:8443"})
    assert p.allows_host(f"{PUBLIC}:8443") and p.allows_host(PUBLIC)
    assert not p.allows_host(f"{PUBLIC}:443")
    assert p.allows_origin(f"https://{PUBLIC}:8443") and not p.allows_origin(f"https://{PUBLIC}")


def test_origin_check_needs_scheme_host_and_port():
    p = policy()
    assert p.allows_origin(PUBLIC_URL) and p.allows_origin(f"{PUBLIC_URL}/settings?x=1")  # Referer form
    assert p.allows_origin(f"https://{EXTRA}") and p.allows_origin("http://localhost:5173")
    for bad in (f"http://{PUBLIC}", f"https://{PUBLIC}:444", f"https://u@{PUBLIC}", f"https://a.{PUBLIC}",
                "https://xn--agents-0xa.example.test", "null", "", "ws://agentos.example.test", "https://evil.test"):
        assert not p.allows_origin(bad), bad


@pytest.mark.parametrize("env,needle", [
    ({"AGENTOS_PUBLIC_URL": f"http://{PUBLIC}"}, "must use https"),
    ({"AGENTOS_PUBLIC_URL": f"https://u:p@{PUBLIC}"}, "credentials"),
    ({"AGENTOS_PUBLIC_URL": f"https://{PUBLIC}/agentos"}, "without a path"),
    ({"AGENTOS_PUBLIC_URL": f"https://{PUBLIC}/?a=1"}, "query or fragment"),
    ({"AGENTOS_PUBLIC_URL": "ftp://x.example.test"}, "https://"),
    ({"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_PUBLIC_HOSTS": "*.example.test"}, "AGENTOS_PUBLIC_HOSTS"),
    ({"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_PUBLIC_HOSTS": "hooks.example.test:443"}, "AGENTOS_PUBLIC_HOSTS"),
    ({"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_V1_NO_AUTH": "1"}, "AGENTOS_V1_NO_AUTH"),
    ({"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_DEV": "1"}, "AGENTOS_DEV"),
    ({"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_TRUSTED_PROXIES": "10.0.0.0/8,0.0.0.0/0"}, "every address"),
    ({"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_TRUSTED_PROXIES": "::/0"}, "every address"),
])
def test_misconfigured_server_mode_refuses_to_start(env, needle):
    with pytest.raises(ServerModeError) as e:
        enforce_server_mode(env)
    assert needle in str(e.value)
    assert "u:p" not in str(e.value)  # problems are reported by name, never with the value


def test_http_public_url_allowed_only_for_loopback_testing():
    for url in ("http://127.0.0.1:8000", "http://localhost:8000"):
        p = enforce_server_mode({"AGENTOS_PUBLIC_URL": url})
        assert not p.problems and not p.https


# ------------------------------------------------------------------------------------------------ app level


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(pw, "LOG_N", 10)


def _env(monkeypatch, tmp_path, public_url: Optional[str] = PUBLIC_URL, **extra: str):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    for k in ("AGENTOS_MONGO_URI", "AGENTOS_REDIS_URI", "AGENTOS_REDIS_URL", "AGENTOS_OFFLINE", "AGENTOS_V1_NO_AUTH",
              "AGENTOS_DEV", "AGENTOS_PUBLIC_HOSTS", "AGENTOS_TRUSTED_PROXIES", "AGENTOS_INPROCESS_WORKER"):
        monkeypatch.delenv(k, raising=False)
    if public_url:
        monkeypatch.setenv("AGENTOS_PUBLIC_URL", public_url)
    else:
        monkeypatch.delenv("AGENTOS_PUBLIC_URL", raising=False)
    for k, v in extra.items():
        monkeypatch.setenv(k, v)
    p = tmp_path / "project"
    p.mkdir(exist_ok=True)
    (p / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return p


def _client(app, host: str, *, scheme: str = "https", peer: str = "127.0.0.1", **headers: str) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, client=(peer, 50000)), base_url=f"{scheme}://{host}",
                       headers={"Host": host, **headers})


@asynccontextmanager
async def running(project):
    from agentos_server.app import create_app

    app = create_app(project_path=str(project))
    async with app.router.lifespan_context(app):
        yield app


@pytest.mark.asyncio
async def test_server_mode_accepts_public_host_on_api_ui_and_callbacks(monkeypatch, tmp_path):
    project = _env(monkeypatch, tmp_path, AGENTOS_PUBLIC_HOSTS=EXTRA)
    async with running(project) as app:
        for host in (PUBLIC, f"{PUBLIC}:443", EXTRA, "localhost"):
            async with _client(app, host, Authorization=f"Bearer {LEGACY}") as c:
                assert (await c.get("/api/health")).status_code == 200, host
                assert (await c.get("/api/v2/flows")).status_code == 200, host  # authenticated /api/v2
                assert (await c.get("/")).status_code != 400, host            # UI (404 when no build exists)
                assert (await c.get("/api/v2/oauth/callback")).status_code != 400, host  # OAuth callback route
                assert (await c.get("/api/v2/auth/sso/oidc/callback")).status_code != 400, host  # OIDC callback


@pytest.mark.asyncio
@pytest.mark.parametrize("host", [h for h in LOOKALIKES if h][:12])
async def test_server_mode_rejects_other_hosts_everywhere(monkeypatch, tmp_path, host):
    project = _env(monkeypatch, tmp_path)
    async with running(project) as app:
        transport = ASGITransport(app=app, client=("127.0.0.1", 50000))
        async with AsyncClient(transport=transport, base_url="https://placeholder.invalid") as c:
            for path in ("/api/health", "/api/v2/flows", "/", "/hooks/x", "/api/v2/integrations/slack/interactions"):
                # raw UTF-8 bytes on the wire for the unicode look-alikes (an attacker is not limited to ASCII)
                r = await c.get(path, headers={"Host": host.encode("utf-8"), "Authorization": f"Bearer {LEGACY}"})
                assert r.status_code == 400, (host, path, r.status_code)
                assert "server mode" in r.json()["detail"]


@pytest.mark.asyncio
async def test_local_mode_unchanged_public_host_refused_except_hooks(monkeypatch, tmp_path):
    project = _env(monkeypatch, tmp_path, public_url=None, AGENTOS_PUBLIC_HOSTS=PUBLIC)
    async with running(project) as app:
        async with _client(app, PUBLIC, Authorization=f"Bearer {LEGACY}") as c:
            r = await c.get("/api/v2/flows")
            assert r.status_code == 400 and "localhost and 127.0.0.1 only" in r.json()["detail"]
            assert (await c.get("/")).status_code == 400
            assert (await c.post("/hooks/missing", json={})).status_code != 400  # hooks: AGENTOS_PUBLIC_HOSTS
        async with _client(app, "localhost", scheme="http") as c:
            r = await c.get("/api/health")
            assert r.status_code == 200 and "strict-transport-security" not in r.headers  # no HSTS in local mode


@pytest.mark.asyncio
async def test_forwarded_host_only_from_trusted_proxy(monkeypatch, tmp_path):
    project = _env(monkeypatch, tmp_path, AGENTOS_TRUSTED_PROXIES="10.9.8.0/24")
    auth = {"Authorization": f"Bearer {LEGACY}"}
    async with running(project) as app:
        # trusted proxy: internal Host + X-Forwarded-Host = public host -> accepted
        async with _client(app, "agentos-api.agentos.svc", peer=PROXY_IP, **auth,
                           **{"X-Forwarded-Host": PUBLIC, "X-Forwarded-Proto": "https"}) as c:
            assert (await c.get("/api/v2/flows")).status_code == 200
        # trusted proxy forwarding a look-alike: not used; the internal Host is not allowed either -> 400
        async with _client(app, "agentos-api.agentos.svc", peer=PROXY_IP, **auth,
                           **{"X-Forwarded-Host": f"{PUBLIC}.evil.test"}) as c:
            assert (await c.get("/api/v2/flows")).status_code == 400
        # untrusted peer: X-Forwarded-Host ignored -> the real (bad) Host decides -> 400
        async with _client(app, "evil.test", peer="203.0.113.9", **auth, **{"X-Forwarded-Host": PUBLIC}) as c:
            assert (await c.get("/api/v2/flows")).status_code == 400


def test_websocket_origin_and_host_in_server_mode(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

    from agentos_server.app import create_app

    project = _env(monkeypatch, tmp_path)
    app = create_app(project_path=str(project))

    with TestClient(app, base_url=PUBLIC_URL) as tc:
        def ws_code(host: str, origin: str) -> Optional[int]:
            try:
                with tc.websocket_connect("/api/v2/flows/f/runs/r/events", headers={"Host": host, "Origin": origin},
                                          subprotocols=[f"agentos.token.{LEGACY}", "agentos.v1"]) as ws:
                    ws.close()
                    return None
            except WebSocketDisconnect as e:
                return e.code

        assert ws_code(PUBLIC, PUBLIC_URL) not in (4401, 4403)          # passes the security middleware
        assert ws_code(PUBLIC, f"https://a.{PUBLIC}") == 4401           # look-alike origin
        assert ws_code(PUBLIC, f"http://{PUBLIC}") == 4401              # wrong scheme
        assert ws_code(f"{PUBLIC}.evil.test", PUBLIC_URL) == 4401       # look-alike host


async def _viewer_session(app, host: str, origin: str) -> tuple[AsyncClient, Any, str]:
    if await app.state.access.find_user("vic") is None:
        await app.state.access.create_user("vic", None, "viewer", PASSWORD)
    c = _client(app, host, Origin=origin)
    r = await c.post("/api/v2/auth/login", json={"username": "vic", "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c, r, r.json()["me"]["csrf_token"]


@pytest.mark.asyncio
async def test_session_cookie_secure_httponly_strict_and_hsts(monkeypatch, tmp_path):
    project = _env(monkeypatch, tmp_path)
    async with running(project) as app:
        c, r, _csrf = await _viewer_session(app, PUBLIC, PUBLIC_URL)
        cookie = r.headers["set-cookie"].lower()
        assert "secure" in cookie and "httponly" in cookie and "samesite=strict" in cookie
        assert r.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
        # also over a plain-http loopback request (port-forward): the cookie stays Secure
        async with _client(app, "localhost", scheme="http", Origin="http://localhost:5173") as lc:
            r2 = await lc.post("/api/v2/auth/login", json={"username": "vic", "password": PASSWORD})
            assert r2.status_code == 200 and "secure" in r2.headers["set-cookie"].lower()
        await c.aclose()


@pytest.mark.asyncio
async def test_csrf_origin_uses_the_same_allowlist(monkeypatch, tmp_path):
    project = _env(monkeypatch, tmp_path)
    async with running(project) as app:
        c, _r, csrf = await _viewer_session(app, PUBLIC, PUBLIC_URL)
        for bad in (f"https://a.{PUBLIC}", f"http://{PUBLIC}", "https://xn--agents-0xa.example.test"):
            r = await c.post("/api/v2/auth/logout", headers={"Origin": bad, "X-AgentOS-CSRF": csrf})
            assert r.status_code == 403 and "CSRF" in r.text, (bad, r.status_code, r.text)
        # the public login route refuses a cross-site POST from a look-alike origin
        async with _client(app, PUBLIC, Origin=f"https://{PUBLIC}.evil.test") as x:
            r = await x.post("/api/v2/auth/login", json={"username": "vic", "password": PASSWORD})
            assert r.status_code == 403 and "Cross-site" in r.text
        r = await c.post("/api/v2/auth/logout", headers={"Origin": PUBLIC_URL, "X-AgentOS-CSRF": csrf})
        assert r.status_code == 200, r.text
        await c.aclose()


@pytest.mark.asyncio
async def test_setup_disabled_once_an_admin_exists(monkeypatch, tmp_path):
    project = _env(monkeypatch, tmp_path)
    body = {"username": "root", "display_name": "Root", "password": PASSWORD}
    async with running(project) as app:
        async with _client(app, PUBLIC, Origin=PUBLIC_URL) as anon:
            assert (await anon.post("/api/v2/auth/setup", json=body)).status_code == 401  # never without the token
        await app.state.access.create_user("root", None, "admin", PASSWORD)
        async with _client(app, PUBLIC, Origin=PUBLIC_URL, Authorization=f"Bearer {LEGACY}") as c:
            r = await c.post("/api/v2/auth/setup", json={**body, "username": "second"})
            assert r.status_code == 409, r.text


@pytest.mark.parametrize("env", [
    {"AGENTOS_PUBLIC_URL": f"http://{PUBLIC}"},
    {"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_V1_NO_AUTH": "1"},
    {"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_PUBLIC_HOSTS": "*.example.test"},
])
def test_create_app_refuses_misconfigured_server_mode(monkeypatch, tmp_path, env):
    from agentos_server.app import create_app

    project = _env(monkeypatch, tmp_path, public_url=None, **env)
    with pytest.raises(ServerModeError, match="Server mode refused to start"):
        create_app(project_path=str(project))


# ------------------------------------------------------------------------------------------------ T4 + E2E


@pytest.mark.asyncio
async def test_callback_urls_never_echo_the_request_host(monkeypatch, tmp_path):
    """Host-header poisoning: start OAuth through an allowed but different Host; the redirect_uri is the public URL."""
    from agentos.integrations.oauth.http import OAuthHttp
    from tests.unit.agentos.oauth.fake_provider import CANARY_CLIENT_SECRET, FakeProvider

    project = _env(monkeypatch, tmp_path, AGENTOS_PUBLIC_HOSTS=EXTRA, AGENTOS_TRUSTED_PROXIES="10.9.8.0/24")
    fake = FakeProvider().start()
    try:
        async with running(project) as app:
            app.state.oauth.http = OAuthHttp(allowlist=["127.0.0.1"], rewrite=fake.rewrite)
            fake.clients["slack-client"] = CANARY_CLIENT_SECRET
            async with _client(app, "localhost", Authorization=f"Bearer {LEGACY}") as c:
                r = await c.post("/api/v2/oauth/apps", json={"id": "slack", "provider": "slack",
                                                             "client_id": "slack-client",
                                                             "client_secret": CANARY_CLIENT_SECRET})
                assert r.status_code in (200, 201), r.text
            for host, extra in ((EXTRA, {}), ("localhost", {}),
                                ("agentos-api.svc", {"X-Forwarded-Host": EXTRA, "X-Forwarded-Proto": "https"})):
                peer = PROXY_IP if extra else "127.0.0.1"
                async with _client(app, host, peer=peer, Authorization=f"Bearer {LEGACY}", **extra) as c:
                    r = await c.post("/api/v2/oauth/connections/start",
                                     json={"app_id": "slack", "purpose": "send", "name": "bot"})
                    assert r.status_code == 200, r.text
                    q = parse_qs(urlsplit(r.json()["authorize_url"]).query)
                    assert q["redirect_uri"] == [f"{PUBLIC_URL}/api/v2/oauth/callback"], host
            assert app.state.sso.redirect_uri == f"{PUBLIC_URL}/api/v2/auth/sso/oidc/callback"
            assert app.state.sso.saml_acs_url == f"{PUBLIC_URL}/api/v2/auth/sso/saml/acs"
            assert app.state.public_url == PUBLIC_URL
    finally:
        fake.stop()


@pytest.mark.asyncio
async def test_e2e_slack_interaction_and_oauth_callback_through_fake_reverse_proxy(monkeypatch, tmp_path):
    """MOCK end-to-end: the ingress (trusted peer) rewrites Host to the service name and forwards the public host."""
    from tests.unit.agentos.oauth.fake_provider import FakeProvider
    from tests.integration.server import remote_approvals_env as rae

    project = rae.set_project_env(monkeypatch, tmp_path, public_url=rae.PUBLIC_URL)
    monkeypatch.setenv("AGENTOS_TRUSTED_PROXIES", "10.9.8.0/24")
    public = urlsplit(rae.PUBLIC_URL).hostname
    fwd = {"X-Forwarded-Host": public, "X-Forwarded-Proto": "https", "X-Forwarded-For": "198.51.100.20"}
    fake = FakeProvider().start()
    try:
        async with rae.running(project, fake) as env:
            await env.setup()
            rid = await env.start_run({"text": "Thanks, your ticket is solved."})
            body, headers = env.signed(env.payload(env.button_value()))
            # the same signed request from a direct (untrusted) client with a spoofed forwarded host: refused
            async with _client(env.app, "agentos-api.agentos.svc", peer="203.0.113.9", **fwd) as direct:
                assert (await direct.post(rae.INTERACT, content=body, headers=headers)).status_code == 400
            async with _client(env.app, "agentos-api.agentos.svc", peer=PROXY_IP, **fwd) as proxied:
                r = await proxied.post(rae.INTERACT, content=body, headers=headers)
                assert r.status_code == 200 and r.json()["text"].startswith("Approved."), r.text
            await env.wait_status(rid, "succeeded")
            assert len(env.mt.sent_calls) == 1 and len(await env.decisions(rid)) == 1

            # OAuth: start through the proxy, the "browser" follows the provider redirect back through the proxy
            async with _client(env.app, "agentos-api.agentos.svc", peer=PROXY_IP,
                               Authorization=f"Bearer {rae.LEGACY}", **fwd) as admin:
                r = await admin.post("/api/v2/oauth/connections/start",
                                     json={"app_id": "slack", "purpose": "send", "name": "proxied-bot"})
                assert r.status_code == 200, r.text
                set_cookie = r.headers["set-cookie"]
                assert "secure" in set_cookie.lower() and "samesite=lax" in set_cookie.lower()
                cookie_pair = set_cookie.split(";", 1)[0]
                loc = fake.authorize(r.json()["authorize_url"])
                assert loc.startswith(f"{rae.PUBLIC_URL}/api/v2/oauth/callback?")
                parts = urlsplit(loc)
                admin.cookies.clear()
                cb = await admin.get(f"{parts.path}?{parts.query}", headers={"Cookie": cookie_pair})
                assert cb.status_code == 303 and cb.headers["location"].endswith("oauth=connected"), cb.headers
                assert cb.headers["strict-transport-security"].startswith("max-age=31536000")
    finally:
        fake.stop()


# ------------------------------------------------------------------------------------------------ doctor


@pytest.mark.parametrize("env,status,needle", [
    ({}, "info", "local mode"),
    ({"AGENTOS_PUBLIC_URL": PUBLIC_URL, "AGENTOS_PUBLIC_HOSTS": EXTRA, "AGENTOS_TRUSTED_PROXIES": "10.9.8.0/24"},
     "ok", f"allowed hosts 127.0.0.1, localhost, {PUBLIC}, {EXTRA}"),
    ({"AGENTOS_PUBLIC_URL": f"http://{PUBLIC}", "AGENTOS_PUBLIC_HOSTS": "*.example.test"}, "fail", "refuses to start"),
])
def test_doctor_reports_server_mode_by_name_only(monkeypatch, tmp_path, env, status, needle):
    import json

    from typer.testing import CliRunner

    from agentos.cli.main import app as cli

    home = tmp_path / "home"
    home.mkdir()
    for k, v in {"AGENTOS_VAULT_PATH": "vault.json", "AGENTOS_MASTER_KEY_FILE": "master.key",
                 "AGENTOS_API_TOKEN_FILE": "api.token", "AGENTOS_DATA_DIR": "data"}.items():
        monkeypatch.setenv(k, str(home / v))
    for k in ("AGENTOS_MASTER_KEY", "AGENTOS_MONGO_URI", "AGENTOS_REDIS_URI", "AGENTOS_PUBLIC_URL",
              "AGENTOS_PUBLIC_HOSTS", "AGENTOS_TRUSTED_PROXIES", "AGENTOS_V1_NO_AUTH", "AGENTOS_DEV"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    runner = CliRunner()
    proj = tmp_path / "proj"
    assert runner.invoke(cli, ["init", str(proj), "--no-admin"]).exit_code == 0
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    res = runner.invoke(cli, ["doctor", "--project", str(proj), "--port", "0", "--json"])
    out = json.loads(res.output[res.output.index("{"):])
    check = next(c for c in out["checks"] if c["name"] == "server_mode")
    assert check["status"] == status and needle in check["detail"], check
    if status == "fail":
        assert res.exit_code != 0
        assert "*.example.test" not in check["detail"] and f"http://{PUBLIC}" not in check["detail"]  # names only
        assert out["server_mode"]["problems"]
