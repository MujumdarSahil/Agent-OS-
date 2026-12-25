"""Security review 2026-12-25, F4: the per-IP limit runs before the workspace search and its table is bounded."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from agentos_server import routes_hooks as rh


@pytest.fixture(autouse=True)
def _clean():
    rh._IP_RATE_LIMITS.clear()
    yield
    rh._IP_RATE_LIMITS.clear()


@pytest.mark.asyncio
async def test_limited_ip_triggers_no_workspace_search(monkeypatch):
    searches = []

    async def search(request, secret_path):
        searches.append(secret_path)
        return "default"

    monkeypatch.setattr(rh, "_webhook_workspace", search)
    monkeypatch.setattr(rh, "_MAX_REQUESTS_PER_IP", 3)
    app = FastAPI()
    app.include_router(rh.router)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://localhost") as c:
        codes = [(await c.post("/hooks/guess", content=b"x", headers={"content-type": "text/plain"})).status_code
                 for _ in range(6)]
    assert codes == [415, 415, 415, 429, 429, 429]
    assert len(searches) == 3


def test_table_is_bounded_and_keeps_active_addresses(monkeypatch):
    monkeypatch.setattr(rh, "_MAX_TRACKED_IPS", 50, raising=False)
    for i in range(500):
        assert rh._check_ip_rate_limit(f"10.0.{i // 250}.{i % 250}")
        rh._check_ip_rate_limit("192.0.2.1")
    assert len(rh._IP_RATE_LIMITS) <= 50
    assert not rh._check_ip_rate_limit("192.0.2.1")  # an address in use was never evicted: still limited


def test_idle_addresses_are_dropped(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(rh.time, "monotonic", lambda: now[0])
    for i in range(20):
        rh._check_ip_rate_limit(f"10.0.0.{i}")
    now[0] += 61
    rh._check_ip_rate_limit("10.0.1.1")
    assert list(rh._IP_RATE_LIMITS) == ["10.0.1.1"]
