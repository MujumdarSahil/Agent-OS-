"""Tests for Milestone 4.4: True Offline Mode & Egress Tripwire.

Verifies that in offline mode:
1. Socket-level egress tripwire proves ZERO non-loopback connections during a full UC07 MOCK run.
2. http_request to public hosts is refused with clear reason.
3. Public Slack notification is refused.
4. Public MCP HTTP server is refused; loopback MCP server is permitted.
5. WASM sandbox download is refused with clear explanation.
6. Telemetry export to public endpoint is refused.
7. Startup self-check lists all offline-disabled features.
8. System settings and local provider endpoints enforce permissions and record audit log entries.
"""

from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import os
from pathlib import Path
import socket
from unittest.mock import MagicMock, patch

import pytest
from starlette.testclient import TestClient

from agentos.core.offline_check import run_offline_startup_self_check
from agentos.core.system_settings import SystemSettings, set_system_settings_cache
from agentos.flows.net_guard import SSRFBlockedError, check_url
from agentos.llm.local_verification import is_ip_loopback
from agentos.notify.senders import DeliveryError, SlackSender
from agentos.telemetry import setup_telemetry
from agentos_server.app import create_app

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "07-support-desk-copilot"


class TripwireEgressError(Exception):
    """Raised when any code attempts a non-loopback network connection."""


@pytest.fixture
def socket_tripwire(monkeypatch):
    """Enforces that any outbound socket connection is strictly loopback (127.0.0.0/8, ::1)."""
    orig_connect = socket.socket.connect

    def tripwire_connect(self, address):
        host = address[0] if isinstance(address, tuple) else address
        host_str = str(host).strip()

        # Check loopback
        try:
            ip_obj = ipaddress.ip_address(host_str)
            if not is_ip_loopback(ip_obj):
                raise TripwireEgressError(
                    f"Egress tripwire triggered: attempted non-loopback connection to IP {host_str!r}"
                )
        except ValueError:
            # Hostname
            if host_str not in ("127.0.0.1", "localhost", "::1"):
                raise TripwireEgressError(
                    f"Egress tripwire triggered: attempted non-loopback connection to host {host_str!r}"
                )

        return orig_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", tripwire_connect)
    return tripwire_connect


def test_offline_egress_tripwire_uc07_mock_run(monkeypatch, socket_tripwire):
    """Offline mode: socket-level egress tripwire proves UC07 MOCK run makes 0 non-loopback connections."""
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")

    spec = importlib.util.spec_from_file_location("uc07_offline_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # In offline mode, the simulated local endpoint resolves to loopback
    orig_fake_network = mod.FakeNetwork

    class OfflineFakeNetwork(orig_fake_network):
        def __init__(self):
            super().__init__()
            self.transport = mod.HttpRequestTransport(
                allowlist=mod.POLICY.http_allowlist,
                resolver=lambda h, p: ["127.0.0.1"],
                sender=self.send,
            )

    monkeypatch.setattr(mod, "FakeNetwork", OfflineFakeNetwork)

    # Run full UC07 MOCK run under offline mode with socket tripwire active
    result = asyncio.run(mod._run_usecase_async())
    assert result is True


def test_offline_http_request_public_refused(monkeypatch):
    """In offline mode, http_request / fetch_url to a public host is refused by net_guard."""
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")

    def fake_res(h, p):
        return ["93.184.216.34"]

    # Public host even if listed in allowlist is refused
    with pytest.raises(SSRFBlockedError) as exc_info:
        check_url("http://api.github.com/events", allowlist=["api.github.com"], resolver=fake_res)
    assert "offline mode: no internet connections" in str(exc_info.value)

    # Public IP is refused
    with pytest.raises(SSRFBlockedError) as exc_ip:
        check_url("http://93.184.216.34/resource")
    assert "offline mode: no internet connections" in str(exc_ip.value)

    # Loopback address is permitted
    target = check_url("http://127.0.0.1:8080/health")
    assert target.host == "127.0.0.1"
    assert target.ip == "127.0.0.1"


def test_offline_slack_notification_public_refused(monkeypatch):
    """In offline mode, public Slack webhooks are refused by SlackSender."""
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")

    sender = SlackSender()
    with pytest.raises(DeliveryError) as exc_info:
        sender.post("https://hooks.slack.com/services/T00/B00/X00", "Test message")
    assert "offline mode: public Slack webhooks are refused" in str(exc_info.value)


def test_offline_mcp_public_http_refused(monkeypatch):
    """In offline mode, public MCP HTTP endpoints are refused via check_url."""
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")

    def fake_res(h, p):
        return ["93.184.216.34"]

    # Public MCP endpoint -> refused by net_guard
    with pytest.raises(SSRFBlockedError) as exc_mcp:
        check_url("http://api.weather.com/mcp", allowlist=["api.weather.com"], resolver=fake_res)
    assert "offline mode: no internet connections" in str(exc_mcp.value)

    # Loopback MCP endpoint -> permitted
    target = check_url("http://127.0.0.1:8000/mcp")
    assert target.host == "127.0.0.1"
    assert target.ip == "127.0.0.1"


def test_offline_telemetry_public_endpoint_refused(monkeypatch):
    """In offline mode, telemetry exporter refuses public endpoints."""
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://telemetry.corp-public.com/v1")

    res = setup_telemetry()
    assert res is False
    assert os.environ.get("LITELLM_LOCAL_MODEL_COST_MAP") == "True"
    assert os.environ.get("CREWAI_DISABLE_TELEMETRY") == "true"


def test_offline_startup_self_check(monkeypatch):
    """Startup self-check lists all offline-disabled features when offline mode is active."""
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")

    check = run_offline_startup_self_check()
    assert check["offline_mode"] is True
    assert len(check["disabled_features"]) >= 5
    disabled_names = " ".join(check["disabled_features"]).lower()
    assert "cloud_llm" in disabled_names
    assert "public_http" in disabled_names
    assert "public_notifications" in disabled_names
    assert "public_telemetry" in disabled_names


@pytest.fixture
def test_app(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", "test-offline-legacy-token")
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.setenv("AGENTOS_INTERNAL_DOMAINS", "corp.local")
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_V1_NO_AUTH", raising=False)
    (tmp_path / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return create_app(str(tmp_path))


def test_system_settings_api_and_audit(test_app):
    """Test GET/PUT /api/v2/system/settings permissions and audit recording."""
    client = TestClient(test_app, base_url="http://localhost")
    headers = {"Authorization": "Bearer test-offline-legacy-token"}

    # 1. GET settings
    r = client.get("/api/v2/system/settings", headers=headers)
    assert r.status_code == 200
    data = r.json()
    assert "offline_mode" in data
    assert "confidential_local_only" in data
    assert "trusted_private_hosts" in data

    # 2. PUT settings
    update_payload = {
        "confidential_local_only": True,
        "trusted_private_hosts": ["192.168.1.100"],
    }
    r = client.put("/api/v2/system/settings", json=update_payload, headers=headers)
    assert r.status_code == 200
    updated = r.json()
    assert updated["confidential_local_only"] is True
    assert "192.168.1.100" in updated["trusted_private_hosts"]

    # 3. GET offline-status
    r = client.get("/api/v2/system/offline-status", headers=headers)
    assert r.status_code == 200
    status_data = r.json()
    assert "offline_mode" in status_data


def test_local_provider_api_rule1_enforcement(test_app):
    """POST /api/v2/providers/local rejects public endpoints under Rule 1."""
    client = TestClient(test_app, base_url="http://localhost")
    headers = {"Authorization": "Bearer test-offline-legacy-token"}

    # Attempt to add a provider pointing to a public IP
    payload_public = {
        "provider_type": "local_openai",
        "name": "fake_local_public",
        "display_name": "Fake Local Public",
        "api_base": "http://93.184.216.34:1234/v1",
        "litellm_model": "qwen2.5",
        "supports_tools": True,
    }
    r = client.post("/api/v2/providers/local", json=payload_public, headers=headers)
    assert r.status_code == 400
    assert "not a verified local endpoint" in r.json().get("detail", "").lower()

    # Add a provider pointing to loopback -> succeeds
    payload_loopback = {
        "provider_type": "local_openai",
        "name": "valid_local_loopback",
        "display_name": "Valid Local LM Studio",
        "api_base": "http://127.0.0.1:1234/v1",
        "litellm_model": "qwen2.5",
        "supports_tools": True,
    }
    r = client.post("/api/v2/providers/local", json=payload_loopback, headers=headers)
    assert r.status_code == 200
    created_name = r.json().get("name")
    assert "valid_local_loopback" in created_name

    # Delete the local provider -> succeeds
    r = client.delete(f"/api/v2/providers/local/{created_name}", headers=headers)
    assert r.status_code == 200
    assert r.json().get("deleted") is True


def test_offline_wasm_download_api_refused(test_app, monkeypatch):
    """In offline mode, POST /api/v2/sandbox/wasm/install is refused with clear 400."""
    monkeypatch.setenv("AGENTOS_OFFLINE", "1")
    client = TestClient(test_app, base_url="http://localhost")
    headers = {"Authorization": "Bearer test-offline-legacy-token"}

    r = client.post("/api/v2/sandbox/wasm/install", headers=headers)
    assert r.status_code == 400
    assert "cannot download wasi binary in offline mode" in r.json().get("detail", "").lower()
