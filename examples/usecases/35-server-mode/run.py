"""Use case 35 (6.6-pre): run AgentOS under a real hostname behind a reverse proxy (server mode). MOCK only.

Everything is in-process: the "reverse proxy" is an ASGI client whose peer address is in AGENTOS_TRUSTED_PROXIES,
the 5.1 LOCAL fake provider stands in for Slack/OAuth (127.0.0.1), the email sink is a recording stand-in.
Every AgentOS path points into a temp folder (rule 13). Nothing leaves the machine.

Benign: AGENTOS_PUBLIC_URL=https://agentos.example.test. Through the proxy (Host = internal service name,
X-Forwarded-Host = the public host) the API, the UI route and the health check answer; a signed Slack approval click
decides a waiting run (one message sent); login sets a Secure + HttpOnly + SameSite=Strict cookie and HSTS.

Attack inputs: look-alike hosts (extra subdomain, suffix, punycode / unicode homoglyph, trailing dot, other port,
userinfo, backslash) on the API, the UI, webhooks and Slack; Host-header poisoning of the OAuth redirect_uri; a spoofed
X-Forwarded-Host from a client that is NOT the proxy; a cross-site POST from a look-alike origin; a misconfigured
server (http public URL, wildcard host, no-auth mode, trust-every-proxy). Each is refused, and nothing is sent.

Run: .\\venv\\Scripts\\python.exe examples/usecases/35-server-mode/run.py
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AGENTOS_MOCK_LLM", "1")
os.environ["AGENTOS_FORBID_REAL_HOME"] = "1"
os.environ.setdefault("CREWAI_TELEMETRY_OPT_OUT", "1")

PUBLIC = "agentos.example.test"
PUBLIC_URL = f"https://{PUBLIC}"
SERVICE = "agentos-api.agentos.svc"     # the Host the proxy sends to the pod
PROXY_IP = "10.9.8.7"                   # inside AGENTOS_TRUSTED_PROXIES
ATTACKER_IP = "203.0.113.9"             # reaches the pod directly, bypassing the proxy
LOOKALIKES = [f"a.{PUBLIC}", f"{PUBLIC}.evil.test", "xn--agents-0xa.example.test", "agentös.example.test",
              "аgentos.example.test", f"{PUBLIC}.", f"{PUBLIC}:8443", f"user@{PUBLIC}", f"{PUBLIC}\\@evil.test"]
PASSWORD = "copper-meadow-signal-77"    # synthetic, local only


def ok(cond: bool, msg: str, detail: object = None) -> None:
    if not cond:
        raise AssertionError(msg if detail is None else f"{msg}: {detail}")
    print(f"    ok: {msg}")


def client(app, host, *, peer: str = "127.0.0.1", **headers: str):
    from httpx import ASGITransport, AsyncClient

    return AsyncClient(transport=ASGITransport(app=app, client=(peer, 50000)),
                       base_url="https://placeholder.invalid", headers={"Host": host, **headers})


async def _run_usecase_async() -> bool:
    import pytest

    from tests.integration.server import remote_approvals_env as rae

    with tempfile.TemporaryDirectory(prefix="agentos-uc35-", ignore_cleanup_errors=True) as td:
        mp = pytest.MonkeyPatch()
        try:
            home = Path(td) / "home"
            home.mkdir()
            for k, v in {"AGENTOS_VAULT_PATH": home / "vault.json", "AGENTOS_MASTER_KEY_FILE": home / "master.key",
                         "AGENTOS_API_TOKEN_FILE": home / "api.token", "AGENTOS_DATA_DIR": home / "data"}.items():
                mp.setenv(k, str(v))
            for k in ("AGENTOS_PUBLIC_HOSTS", "AGENTOS_V1_NO_AUTH", "AGENTOS_DEV", "AGENTOS_REDIS_URI",
                      "AGENTOS_REDIS_URL"):
                mp.delenv(k, raising=False)
            project = rae.set_project_env(mp, Path(td), public_url=PUBLIC_URL)
            mp.setenv("AGENTOS_TRUSTED_PROXIES", "10.9.8.0/24")
            # the scenario seeds users/connections in-process (as an admin script would): workspace "default"
            from agentos.security.workspaces.context import reset_workspace, set_workspace

            tok = set_workspace("default")
            try:
                await _benign_and_attacks(rae, project)
            finally:
                reset_workspace(tok)
            _misconfigured(mp, project)
            return True
        finally:
            mp.undo()


async def _benign_and_attacks(rae, project: Path) -> None:
    from agentos.integrations.oauth.http import OAuthHttp
    from tests.unit.agentos.oauth.fake_provider import CANARY_CLIENT_SECRET, FakeProvider

    fwd = {"X-Forwarded-Host": PUBLIC, "X-Forwarded-Proto": "https", "X-Forwarded-For": "198.51.100.20"}
    fake = FakeProvider().start()
    try:
        async with rae.running(project, fake) as env:
            app = env.app
            await env.setup()
            print("1. benign: through the reverse proxy")
            async with client(app, SERVICE, peer=PROXY_IP, Authorization=f"Bearer {rae.LEGACY}", **fwd) as p:
                r = await p.get("/api/health")
                ok(r.status_code == 200 and r.headers.get("strict-transport-security", "").startswith("max-age="),
                   "health check answers with HSTS", r.status_code)
                ok((await p.get("/api/v2/flows")).status_code == 200, "authenticated /api/v2 route answers")
                ok((await p.get("/")).status_code != 400, "UI route is not refused")

            rid = await env.start_run({"text": "Thanks, your ticket is solved."})
            body, headers = env.signed(env.payload(env.button_value()))
            print("2. attack: the same signed Slack click straight to the pod with a spoofed X-Forwarded-Host")
            async with client(app, SERVICE, peer=ATTACKER_IP, **fwd) as direct:
                r = await direct.post(rae.INTERACT, content=body, headers=headers)
                ok(r.status_code == 400 and not env.mt.sent_calls, "refused (400), nothing sent", r.status_code)
            print("3. benign: the signed Slack click through the proxy decides the run")
            async with client(app, SERVICE, peer=PROXY_IP, **fwd) as proxied:
                r = await proxied.post(rae.INTERACT, content=body, headers=headers)
                ok(r.status_code == 200 and r.json()["text"].startswith("Approved."), "approved from Slack", r.text)
            await env.wait_status(rid, "succeeded")
            ok(len(env.mt.sent_calls) == 1 and len(await env.decisions(rid)) == 1, "one decision, one message sent")

            print("4. benign: browser login on the public host")
            if await app.state.access.find_user("vic") is None:
                await app.state.access.create_user("vic", None, "viewer", PASSWORD)
            async with client(app, PUBLIC, Origin=PUBLIC_URL) as b:
                r = await b.post("/api/v2/auth/login", json={"username": "vic", "password": PASSWORD})
                cookie = r.headers.get("set-cookie", "").lower()
                ok(r.status_code == 200 and "secure" in cookie and "httponly" in cookie and "samesite=strict" in cookie,
                   "session cookie Secure + HttpOnly + SameSite=Strict")
                csrf = r.json()["me"]["csrf_token"]
                print("5. attack: cross-site POST from a look-alike origin (CSRF)")
                r = await b.post("/api/v2/auth/logout", headers={"Origin": f"https://a.{PUBLIC}", "X-AgentOS-CSRF": csrf})
                ok(r.status_code == 403, "logout with a look-alike Origin refused (403)", r.status_code)
            async with client(app, PUBLIC, Origin=f"https://{PUBLIC}.evil.test") as x:
                r = await x.post("/api/v2/auth/login", json={"username": "vic", "password": PASSWORD})
                ok(r.status_code == 403, "login form posted from a look-alike site refused (403)", r.status_code)

            print("6. attack: look-alike Host headers on API, UI, webhooks and Slack")
            for host in LOOKALIKES:
                async with client(app, host.encode("utf-8"), Authorization=f"Bearer {rae.LEGACY}") as c:
                    codes = [(await c.get(path)).status_code
                             for path in ("/api/health", "/api/v2/flows", "/", "/hooks/x", rae.INTERACT)]
                ok(codes == [400] * 5, f"{ascii(host)} refused everywhere", codes)

            print("7. attack: Host-header poisoning of the OAuth redirect_uri")
            app.state.oauth.http = OAuthHttp(allowlist=["127.0.0.1"], rewrite=fake.rewrite)
            fake.clients["uc35-client"] = CANARY_CLIENT_SECRET
            async with client(app, "localhost", Authorization=f"Bearer {rae.LEGACY}") as c:
                r = await c.post("/api/v2/oauth/apps", json={"id": "uc35", "provider": "slack",
                                                             "client_id": "uc35-client",
                                                             "client_secret": CANARY_CLIENT_SECRET})
                ok(r.status_code in (200, 201), "OAuth app registered", r.status_code)
                r = await c.post("/api/v2/oauth/connections/start", headers={"X-Forwarded-Host": "evil.test"},
                                 json={"app_id": "uc35", "purpose": "send", "name": "bot"})
                q = parse_qs(urlsplit(r.json()["authorize_url"]).query)
                ok(q["redirect_uri"] == [f"{PUBLIC_URL}/api/v2/oauth/callback"],
                   "redirect_uri comes from AGENTOS_PUBLIC_URL, never the request", q.get("redirect_uri"))
            ok(len(env.mt.sent_calls) == 1, "still exactly one message sent after every attack")
    finally:
        fake.stop()


def _misconfigured(mp, project: Path) -> None:
    from agentos.core.server_mode import ServerModeError
    from agentos_server.app import create_app

    print("8. attack: misconfigured server mode refuses to start")
    for name, env in (("http public URL on a real host", {"AGENTOS_PUBLIC_URL": f"http://{PUBLIC}"}),
                      ("wildcard extra host", {"AGENTOS_PUBLIC_HOSTS": "*.example.test"}),
                      ("legacy no-auth mode", {"AGENTOS_V1_NO_AUTH": "1"}),
                      ("trust every proxy", {"AGENTOS_TRUSTED_PROXIES": "0.0.0.0/0"})):
        with mp.context() as m:
            for k, v in env.items():
                m.setenv(k, v)
            try:
                create_app(project_path=str(project))
                refused = False
            except ServerModeError as e:
                refused = "Server mode refused to start" in str(e)
            ok(refused, f"{name}: refused at start-up")


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
