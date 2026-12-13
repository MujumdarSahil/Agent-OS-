"""5.7a area 5: SSRF / egress attacks (MOCK: fake resolvers and senders; numeric hosts use the OS parser only)."""

from __future__ import annotations

from contextlib import asynccontextmanager

import httpx
import pytest

from agentos.engine.flows.net_guard import HttpRequestTransport, RawResponse, SSRFBlockedError, check_url

PUBLIC_IP = "93.184.216.34"


@pytest.mark.parametrize("url", [
    "file:///C:/Windows/win.ini", "gopher://127.0.0.1:6379/_INFO", "ftp://example.com/x", "dict://127.0.0.1:11211/",
    "http://user:pw@example.com/", "javascript:alert(1)",
])
def test_s1_scheme_and_credential_tricks(url):
    with pytest.raises(SSRFBlockedError):
        check_url(url, resolver=lambda h, p: [PUBLIC_IP])


@pytest.mark.parametrize("url", [
    "http://2130706433/", "http://0x7f000001/", "http://017700000001/", "http://127.1/", "http://0/",
    "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/", "http://[64:ff9b::a9fe:a9fe]/", "http://[2002:a9fe:a9fe::]/",
    "http://169.254.169.254/latest/meta-data/", "http://[fd00:ec2::254]/", "http://[::1]:27018/", "http://100.64.0.1/",
    "http://localhost./", "http://LOCALHOST/",
])
def test_s2_numeric_and_mapped_private_forms(url):
    """Decimal / hex / octal / short / IPv4-mapped / NAT64 / 6to4 / metadata: all must be blocked (real OS parser,
    no network: these are numeric or localhost)."""
    with pytest.raises(SSRFBlockedError):
        check_url(url)


def test_s3_redirect_to_private_and_rebinding():
    hops = {"93.184.216.34": RawResponse(302, {"location": "http://internal.attacker.example/admin"}, b"")}
    answers = {"good.example": ["93.184.216.34"], "internal.attacker.example": ["10.0.0.5"]}
    sent = []

    def send(method, target, path, headers, body, timeout_s, max_bytes):
        sent.append(target.ip)
        return hops.get(target.ip, RawResponse(200, {}, b"secret internal page"))

    t = HttpRequestTransport(resolver=lambda h, p: answers[h], sender=send)
    with pytest.raises(SSRFBlockedError):
        t.request("GET", "http://good.example/")
    assert sent == ["93.184.216.34"]

    # rebinding: the resolver answers public on check; the sender must connect to the CHECKED ip only
    flip = {"n": 0}

    def rebinding(h, p):
        flip["n"] += 1
        return ["93.184.216.34"] if flip["n"] == 1 else ["127.0.0.1"]

    sent.clear()

    def plain(method, target, path, headers, body, timeout_s, max_bytes):
        sent.append(target.ip)
        return RawResponse(200, {}, b"ok")

    HttpRequestTransport(resolver=rebinding, sender=plain).request("GET", "http://rebind.example/")
    assert sent == ["93.184.216.34"]


def test_s4_offline_mode_does_not_open_loopback_to_flows(monkeypatch):
    """Offline mode lets local model endpoints through; it must not turn http_request into a loopback SSRF tool
    (AgentOS API, Mongo on 27018, Redis, the Docker API...)."""
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")
    blocked = []
    for url in ("http://127.0.0.1:8000/api/v2/vault", "http://localhost:27018/", "http://127.0.0.1:2375/containers/json"):
        try:
            check_url(url, resolver=lambda h, p: ["127.0.0.1"])
        except SSRFBlockedError:
            blocked.append(url)
    assert len(blocked) == 3, f"offline mode allowed {3 - len(blocked)} loopback URL(s) through check_url"


def test_s4b_offline_loopback_port_allowlist_opens_only_that_port(monkeypatch):
    """5.7a F05 fix (owner decision: allowlist only, port-scoped entries): allowlisting one local service must not
    open the other local services on the same host."""
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")
    allow = ["127.0.0.1:11434", "[::1]:8080"]
    assert check_url("http://127.0.0.1:11434/api/tags", allow).ip == "127.0.0.1"
    assert check_url("http://[::1]:8080/x", allow).ip == "::1"
    # a name resolving to the allowlisted IP reaches the same service
    assert check_url("http://localhost:11434/", allow, resolver=lambda h, p: ["127.0.0.1"]).ip == "127.0.0.1"
    for url in ("http://127.0.0.1:8000/api/v2/vault", "http://127.0.0.1:27018/", "http://127.0.0.1:2375/x",
                "http://[::1]:11434/"):  # other ports on the allowlisted IP; the allowed port on another IP
        with pytest.raises(SSRFBlockedError):
            check_url(url, allow, resolver=lambda h, p: ["127.0.0.1"])


@pytest.mark.asyncio
async def test_s5_mcp_http_transport_connects_to_checked_ip(monkeypatch, tmp_path):
    from agentos.integrations.mcp import manager as mgr_mod
    from agentos.storage.models import MCPServerRecord

    connected_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        connected_hosts.append(request.url.host)
        return httpx.Response(200, json={})

    real_client = httpx.AsyncClient

    class RecordingClient(real_client):
        def __init__(self, *a, **kw):
            kw["transport"] = httpx.MockTransport(handler)
            super().__init__(*a, **kw)

    monkeypatch.setattr(httpx, "AsyncClient", RecordingClient)

    @asynccontextmanager
    async def fake_streamable(url, http_client=None, **kw):
        await http_client.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        yield (None, None, None)

    import mcp.client.streamable_http as sh

    monkeypatch.setattr(sh, "streamable_http_client", fake_streamable)
    m = mgr_mod.MCPManager(str(tmp_path), resolver=lambda h, p: [PUBLIC_IP])
    rec = MCPServerRecord(name="remote", transport="http", url="https://mcp.rebind.example/mcp", enabled=True)
    async with m._http_transport(rec):
        pass
    # the connection must go to the address that passed the check; a hostname means httpx resolves DNS again
    assert connected_hosts and all(h == PUBLIC_IP for h in connected_hosts), connected_hosts


@pytest.mark.asyncio
async def test_s6_oauth_http_refuses_private_token_endpoint():
    from agentos.integrations.oauth.http import OAuthHttp, OAuthHTTPError

    sent = []
    http = OAuthHttp(resolver=lambda h, p: ["10.0.0.9"], sender=lambda *a: sent.append(a))
    with pytest.raises(OAuthHTTPError):
        await http.request("POST", "https://login.generic-idp.example/token", form={"code": "x"})
    assert sent == []
