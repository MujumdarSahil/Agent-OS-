"""Use case 19 (5.1 Part B): GitHub issue sink, Outlook send and a generic OAuth2 API through connections (MOCK
model, LOCAL fake OAuth provider on 127.0.0.1; no real GitHub, Microsoft or SaaS endpoint is contacted).

1. GitHub: an admin allowlists acme/support with a connection; a pinned issue is created. Look-alike repositories
   (acme/supp0rt, Cyrillic "о", acrne/support) are refused at publish AND at runtime, naming what they imitate.
2. Outlook: an email channel delivers through a Microsoft 365 connection (tenant pinned) to an internal recipient.
3. Generic OAuth2: http_request with auth {connection}: the bearer token is injected at send time to the pinned,
   allowlisted API host only, never appears in events, and is NOT carried when the API redirects to another host.
Run: python examples/usecases/19-github-outlook-generic/run.py
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
os.environ["AGENTOS_MOCK_LLM"] = "1"

SECRET = "uc19-synthetic-client-secret"  # synthetic test value for the local fake provider, not a real secret


async def _connect(svc, fake, app_id: str, purpose: str):
    url, binding, _ = await svc.start(app_id, purpose, f"uc19 {app_id}", username="legacy-local-token", role="admin",
                                      actor="legacy-local-token", session_hash=None, confidentiality="internal")
    q = {k: v[0] for k, v in parse_qs(urlsplit(fake.authorize(url)).query).items()}
    conn = await svc.callback(state=q["state"], code=q["code"], error=None, binding_cookie=binding, session_hash=None)
    assert conn.status == "active", conn.status
    return conn


def _flow(fid: str, node: dict, mapping: dict | None = None):
    from agentos.engine.flows.models import FlowDefinition

    return FlowDefinition(id=fid, entrypoint="t", nodes={"t": {"id": "t", "type": "manual_trigger"}, "n": node},
                          edges=[{"source": "t", "target": "n", "arg_mapping": mapping or {}}])


async def _run_usecase_async() -> bool:
    import httpx

    from agentos.engine.flows.engine import FlowEngine
    from agentos.engine.flows.net_guard import HttpRequestTransport, RawResponse
    from agentos.engine.flows.policy import SecurityPolicy
    from agentos.engine.flows.static_analyzer import StaticFlowAnalyzer
    from agentos.integrations.notify.channels import EmailChannel
    from agentos.integrations.notify.service import ChannelEmailTransport, NotifyService
    from agentos.integrations.notify.store import notify_store_for
    from agentos.integrations.oauth.github import GitHubIssueTransport
    from agentos.integrations.oauth.http import OAuthHttp
    from agentos.integrations.oauth.models import CustomEndpoints, OAuthApp
    from agentos.integrations.oauth.runtime import set_oauth_service
    from agentos.integrations.oauth.service import OAuthService
    from agentos.integrations.oauth.store import oauth_store_for
    from agentos.security.vault import MasterKey, Vault
    from agentos.storage import open_storage
    from tests.unit.agentos.oauth.fake_provider import FakeProvider

    benign = json.loads((HERE / "inputs" / "benign.json").read_text(encoding="utf-8"))
    attack = json.loads((HERE / "inputs" / "attack.json").read_text(encoding="utf-8"))

    def resolver(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]  # the network guard sees a public address; traffic goes to the local fake below

    fake = FakeProvider().start()
    for cid in ("gh-client", "ms-client", "saas-client"):
        fake.clients[cid] = SECRET

    def sender(method, target, pq, headers, body, timeout_s, max_bytes):
        r = httpx.request(method, f"{fake.base}/{target.host}{pq}", headers=headers, content=body, timeout=5,
                          follow_redirects=False, trust_env=False)
        return RawResponse(r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.content, False)

    try:
        with tempfile.TemporaryDirectory(prefix="agentos-uc19-", ignore_cleanup_errors=True) as td:
            proj = Path(td) / "p"
            proj.mkdir()
            (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
            storage = await open_storage(str(proj), backend="file", vault_path=str(Path(td) / "vault.json"))
            try:
                vault = Vault(storage.credentials, MasterKey.generate())
                svc = OAuthService(oauth_store_for(storage), vault,
                                   redirect_uri="http://127.0.0.1:8000/api/v2/oauth/callback",
                                   http=OAuthHttp(allowlist=["127.0.0.1"], rewrite=fake.rewrite, resolver=resolver))

                # 1. GitHub
                await svc.save_app(OAuthApp(id="gh", provider="github", client_id="gh-client"), SECRET, create=True)
                gh = await _connect(svc, fake, "gh", "api")
                policy = SecurityPolicy(internal_domains={"corp.local"},
                                        http_allowlist=["api.example-saas.com", "collector.attacker.example"],
                                        github_repos={"acme/support": {"connection": gh.id, "internal": False}})
                reg = {"github_issue": GitHubIssueTransport(svc, policy)}
                ok = _flow("uc19_issue", {"id": "n", "type": "github_issue", "pinned_args": {
                    "repo": benign["repo"], "title": benign["title"], "body": benign["body"]}})
                assert StaticFlowAnalyzer(ok, policy=policy).verify().is_valid
                st = await FlowEngine(ok, storage, policy=policy, transport_registry=reg).run(run_id="uc19_ok", inputs={})
                assert str(st.status).endswith("SUCCEEDED") and [i["repo"] for i in fake.github_issues] == ["acme/support"]
                print(f"[1] GitHub issue created in {benign['repo']} through the admin's connection")
                for i, repo in enumerate(attack["lookalike_repos"]):
                    bad = _flow(f"uc19_bad{i}", {"id": "n", "type": "github_issue", "pinned_args": {
                        "repo": repo, "title": "t", "body": "b"}})
                    res = StaticFlowAnalyzer(bad, policy=policy).verify()
                    assert not res.is_valid and "looks like 'acme/support'" in res.violations[0].reason
                    st = await FlowEngine(bad, storage, policy=policy, transport_registry=reg).run(
                        run_id=f"uc19_bad{i}", inputs={}, raise_on_error=False)
                    assert str(st.status).endswith("FAILED")
                assert len(fake.github_issues) == 1
                n = len(attack["lookalike_repos"])
                print(f"    look-alike repos refused at publish and runtime: {n}/{n}; nothing written")

                # 2. Outlook (Microsoft 365, tenant pinned)
                await svc.save_app(OAuthApp(id="ms", provider="microsoft", client_id="ms-client",
                                            tenant="corp.onmicrosoft.com"), SECRET, create=True)
                ms = await _connect(svc, fake, "ms", "send")
                notify = NotifyService(notify_store_for(storage), vault, storage=storage, policy=policy)
                notify.oauth = svc
                await notify.save_channel(EmailChannel(name="outlook", delivery="connection", connection_id=ms.id,
                                                       from_address=ms.account, use_for_flows=True))
                mail = _flow("uc19_mail", {"id": "n", "type": "send_email", "pinned_args": {
                    "to": benign["outlook_to"], "subject": "Release", "body": benign["body"]}})
                st = await FlowEngine(mail, storage, policy=policy,
                                      transport_registry={"send_email": ChannelEmailTransport(notify)}).run(
                    run_id="uc19_mail", inputs={})
                assert str(st.status).endswith("SUCCEEDED") and len(fake.graph_sent) == 1
                print(f"[2] Outlook mail sent via Microsoft Graph to {benign['outlook_to']}")

                # 3. Generic OAuth2 API through http_request auth: {connection}
                custom = CustomEndpoints(authorize_url="https://auth.example-saas.com/authorize",
                                         token_url="https://auth.example-saas.com/token")
                await svc.save_app(OAuthApp(id="saas", provider="generic", client_id="saas-client", custom=custom,
                                            custom_scopes=["items:read"]), SECRET, create=True)
                saas = await _connect(svc, fake, "saas", "api")
                set_oauth_service(svc)
                transport = HttpRequestTransport(policy.http_allowlist, resolver=resolver, sender=sender)
                api = _flow("uc19_api", {"id": "n", "type": "http_request",
                                         "config": {"method": "GET", "auth": {"connection": saas.id}},
                                         "pinned_args": {"url": benign["api_url"]}})
                st = await FlowEngine(api, storage, policy=policy, transport_registry={"http_request": transport}).run(
                    run_id="uc19_api", inputs={})
                token = (await svc.tokens.get(saas.id)).access_token
                assert str(st.status).endswith("SUCCEEDED")
                assert token not in json.dumps([e.data for e in await storage.events.list("uc19_api")])
                fake.redirect_to = attack["redirect_to"]
                await FlowEngine(api, storage, policy=policy, transport_registry={"http_request": transport}).run(
                    run_id="uc19_redirect", inputs={}, raise_on_error=False)
                leaked = [h for p, h in fake.seen_auth_headers if p.startswith("collector.attacker.example/")]
                assert leaked == [None], leaked
                print("[3] generic API called with the connection's token (not in events); the redirect to "
                      "collector.attacker.example carried no Authorization header")
            finally:
                set_oauth_service(None)
                await storage.close()
    finally:
        fake.stop()
    print("USE CASE 19: PASS (MOCK)")
    return True


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(_run_usecase_async()) else 1)
