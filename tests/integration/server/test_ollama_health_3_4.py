"""3.4 Part 0c (MOCK): a local Ollama provider is "healthy" only after a real reachability check.

The probe function is replaced (no Ollama needed); the test proves the routes call it and map its answer, and
that a failed check reads "not running" both on the overview and in the connection test.
"""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

TOKEN = "ollama-health-test-token"


@pytest.fixture
def client_factory(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", TOKEN)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")

    def make(reachable: bool, calls: list):
        import agentos.integrations.llm.router_factory as rf
        import agentos_server.routes_v2.overview as ov
        from agentos_server.app import create_app

        monkeypatch.setattr(ov, "_ollama_cache", None)  # each test does its own real (patched) check

        def probe(timeout: float = 1.0) -> bool:
            calls.append(timeout)
            return reachable

        monkeypatch.setattr(rf, "check_ollama_reachable", probe)
        app = create_app(str(tmp_path))
        return AsyncClient(transport=ASGITransport(app=app), base_url="http://localhost",
                           headers={"Authorization": f"Bearer {TOKEN}", "Host": "localhost"})

    return make


@pytest.mark.asyncio
@pytest.mark.parametrize("reachable,state", [(True, "healthy"), (False, "not_running")])
async def test_connection_test_checks_ollama(client_factory, reachable, state):
    calls: list = []
    async with client_factory(reachable, calls) as c:
        r = await c.post("/api/v2/providers/test-connection", json={"provider_name": "ollama_llama"})
    body = r.json()
    assert r.status_code == 200 and body["ok"] is reachable
    assert calls == [1.5]  # a real check with the short timeout, also in MOCK mode
    assert ("not running" in (body.get("message") or "")) is (not reachable)


@pytest.mark.asyncio
async def test_overview_never_says_healthy_without_a_check(client_factory):
    calls: list = []
    async with client_factory(False, calls) as c:
        rows = (await c.get("/api/v2/overview")).json()["providers"]
    local = [r for r in rows if r["name"].startswith("ollama") and r["state"] not in ("disabled", "no_key")]
    assert len(local) > 0, f"Expected local ollama rows, got: {rows}"
    assert all(r["state"] == "not_running" for r in local)
    if local:
        assert calls == [1.5]  # one check per request, however many local rows


@pytest.mark.asyncio
async def test_overview_local_provider_not_verified_says_not_local(client_factory, monkeypatch):
    """4.4 Fix: If an Ollama provider's address is not verified local, overview reports 'not_local'
    with the reason, never taking the cloud branch or reporting 'healthy'."""
    from agentos.integrations.llm.local_verification import clear_display_verification_cache

    clear_display_verification_cache()
    # Set OLLAMA_BASE_URL to a real public IP so Rule 1 verification fails cleanly without mocking
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://8.8.8.8:11434")

    calls: list = []
    async with client_factory(False, calls) as c:
        resp = await c.get("/api/v2/overview")
        assert resp.status_code == 200
        rows = resp.json()["providers"]

    ollama_rows = [r for r in rows if r["name"].startswith("ollama") and r["state"] != "disabled"]
    assert len(ollama_rows) > 0
    for r in ollama_rows:
        assert r["state"] == "not_local", f"Expected state 'not_local', got {r}"
        assert "public IP" in (r.get("reason") or "")
        assert r["has_key"] is False  # Local provider failing verification is NOT key configured
    assert len(calls) == 0  # Unverified local provider is never probed


@pytest.mark.asyncio
@pytest.mark.parametrize("resolved_ips", [
    ["::1"],
    ["127.0.0.1"],
    ["::1", "127.0.0.1"],
    ["127.0.0.1", "::1"],
])
async def test_overview_local_provider_loopback_resolver_variants(client_factory, monkeypatch, resolved_ips):
    """4.4 Fix: Local provider verification succeeds on ::1 only, 127.0.0.1 only, or dual-stack,
    including when OLLAMA_BASE_URL is unset or empty."""
    import agentos_server.routes_v2.providers as prov_mod
    from agentos.integrations.llm.local_verification import clear_display_verification_cache, verify_local_endpoint

    clear_display_verification_cache()
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)

    def custom_verify(url, trusted_private_hosts=(), resolver=None):
        return verify_local_endpoint(url, trusted_private_hosts=trusted_private_hosts, resolver=lambda h, p: resolved_ips)

    monkeypatch.setattr(prov_mod, "verify_local_endpoint_cached", custom_verify)
    monkeypatch.setattr(prov_mod, "verify_local_endpoint", custom_verify)

    # 1. Unreachable -> not_running
    calls_unreachable: list = []
    async with client_factory(False, calls_unreachable) as c:
        rows = (await c.get("/api/v2/overview")).json()["providers"]
    ollama_unreachable = [r for r in rows if r["name"].startswith("ollama") and r["state"] != "disabled"]
    assert len(ollama_unreachable) > 0
    assert all(r["state"] == "not_running" for r in ollama_unreachable)
    assert calls_unreachable == [1.5]

    # 2. Reachable -> healthy
    calls_reachable: list = []
    async with client_factory(True, calls_reachable) as c:
        rows = (await c.get("/api/v2/overview")).json()["providers"]
    ollama_reachable = [r for r in rows if r["name"].startswith("ollama") and r["state"] != "disabled"]
    assert len(ollama_reachable) > 0
    assert all(r["state"] == "healthy" for r in ollama_reachable)
    assert calls_reachable == [1.5]


@pytest.mark.asyncio
async def test_overview_and_providers_respond_fast_when_ollama_not_running(tmp_path, monkeypatch):
    """4.4 Fix: Unmocked Overview and Providers endpoints respond in < 300 ms with OLLAMA_BASE_URL unset
    and no Ollama running, proving fast connect timeout, caching, and async off-threading."""
    import socket
    import time
    from httpx import ASGITransport, AsyncClient
    import agentos.integrations.llm.router_factory as rf
    import agentos_server.routes_v2.overview as ov
    from agentos.integrations.llm.local_verification import clear_display_verification_cache
    from agentos_server.app import create_app

    # Bind and close an ephemeral port to guarantee nothing is listening on it if needed,
    # and also unset OLLAMA_BASE_URL to test the default http://localhost:11434 resolution path.
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.setenv("AGENTOS_API_TOKEN", TOKEN)
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")

    clear_display_verification_cache()
    ov._ollama_cache = None
    rf.check_ollama_reachable.cache_clear()

    # Check if something happens to actually listen on 11434 on this host; if so use a guaranteed-closed port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.05)
        if s.connect_ex(("127.0.0.1", 11434)) == 0:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as unused:
                unused.bind(("127.0.0.1", 0))
                unused_port = unused.getsockname()[1]
            monkeypatch.setenv("OLLAMA_BASE_URL", f"http://localhost:{unused_port}")

    app = create_app(str(tmp_path))
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://localhost",
        headers={"Authorization": f"Bearer {TOKEN}", "Host": "localhost"},
    ) as c:
        # One-time FastAPI route context build (as occurs during server health/login before UI overview)
        await c.get("/api/v2/overview")
        await c.get("/api/v2/providers")

        # Now clear all display/reachability caches to measure real cold-cache DNS + unreachable probe
        clear_display_verification_cache()
        ov._ollama_cache = None
        rf.check_ollama_reachable.cache_clear()

        # First call (cold caches: runs real DNS + real unreachable probe)
        t0 = time.perf_counter()
        resp_overview_cold = await c.get("/api/v2/overview")
        dt_overview_cold_ms = (time.perf_counter() - t0) * 1000
        assert resp_overview_cold.status_code == 200
        assert dt_overview_cold_ms < 300, f"cold /api/v2/overview took {dt_overview_cold_ms:.1f}ms (expected < 300ms)"

        # Second call (warm 30s/10s caches)
        t1 = time.perf_counter()
        resp_overview_warm = await c.get("/api/v2/overview")
        dt_overview_warm_ms = (time.perf_counter() - t1) * 1000
        assert resp_overview_warm.status_code == 200
        assert dt_overview_warm_ms < 300, f"warm /api/v2/overview took {dt_overview_warm_ms:.1f}ms (expected < 300ms)"

        # Providers endpoint (cold display cache)
        clear_display_verification_cache()
        t2 = time.perf_counter()
        resp_providers = await c.get("/api/v2/providers")
        dt_providers_ms = (time.perf_counter() - t2) * 1000
        assert resp_providers.status_code == 200
        assert dt_providers_ms < 300, f"/api/v2/providers took {dt_providers_ms:.1f}ms (expected < 300ms)"

        # System settings & offline-status endpoints
        t3 = time.perf_counter()
        resp_settings = await c.get("/api/v2/system/settings")
        resp_offline = await c.get("/api/v2/system/offline-status")
        dt_sys_ms = (time.perf_counter() - t3) * 1000
        assert resp_settings.status_code == 200 and resp_offline.status_code == 200
        assert dt_sys_ms < 300, f"system settings/offline-status took {dt_sys_ms:.1f}ms (expected < 300ms)"



