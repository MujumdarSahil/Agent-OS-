"""Tests for Milestone 4.4: Local Models (Rule 1 verification, Ollama discovery, data residency).

MOCK: No network calls, fake loopback/public addresses, simulated DNS and Ollama servers.
"""

from __future__ import annotations

import json
from types import SimpleNamespace as NS
from unittest.mock import MagicMock, patch

import pytest

import agentos.integrations.llm.router_llm as rl
from agentos.storage.system_settings import (
    SystemSettings,
    is_confidential_local_only,
    set_system_settings_cache,
)
from agentos.integrations.llm.local_verification import (
    NotLocalError,
    is_ip_loopback,
    is_ip_private_network,
    rewrite_local_http_url,
    verify_local_endpoint,
)
from agentos.integrations.llm.router_factory import discover_ollama_models
from agentos.integrations.llm.router_llm import AgentOSRouterLLM, AllProvidersFailedError, LLMRefusedError


@pytest.fixture(autouse=True)
def _reset_env(monkeypatch):
    monkeypatch.delenv("AGENTOS_MOCK_LLM", raising=False)
    monkeypatch.delenv("AGENTOS_OFFLINE", raising=False)
    monkeypatch.delenv("AGENTOS_CONFIDENTIAL_LOCAL_ONLY", raising=False)
    set_system_settings_cache(SystemSettings())
    rl.reset_cooldowns()
    yield
    set_system_settings_cache(SystemSettings())
    rl.reset_cooldowns()


def test_rule1_public_ip_is_never_local():
    """Rule 1: A provider resolving to a public IP (e.g. 93.184.216.34) is NOT local."""
    def fake_resolver(host, port):
        return ["93.184.216.34"]

    ok, reason = verify_local_endpoint("http://my-local-named-box.com:11434", resolver=fake_resolver)
    assert ok is False
    assert "public IP" in reason


def test_rule1_loopback_is_local():
    """Rule 1: Loopback IPv4 (127.0.0.1) and IPv6 (::1) are local."""
    def fake_resolver(host, port):
        return ["127.0.0.1"]

    ok, reason = verify_local_endpoint("http://127.0.0.1:11434", resolver=fake_resolver)
    assert ok is True
    assert reason == "loopback address"

    def fake_resolver_v6(host, port):
        return ["::1"]

    ok, reason = verify_local_endpoint("http://[::1]:11434", resolver=fake_resolver_v6)
    assert ok is True
    assert reason == "loopback address"


def test_rule1_admin_marked_private_host_is_local_unmarked_is_not():
    """Rule 1: Admin-marked private RFC 1918 host is local; unmarked private host is NOT."""
    def fake_resolver(host, port):
        return ["192.168.1.100"]

    # Unmarked private host -> False
    ok, reason = verify_local_endpoint(
        "http://192.168.1.100:11434",
        trusted_private_hosts=[],
        resolver=fake_resolver,
    )
    assert ok is False
    assert "is not in admin trusted local model servers" in reason

    # Admin-marked private host -> True
    ok, reason = verify_local_endpoint(
        "http://192.168.1.100:11434",
        trusted_private_hosts=["192.168.1.100"],
        resolver=fake_resolver,
    )
    assert ok is True
    assert "trusted private host" in reason

    # Admin-marked hostname matching private host -> True
    def fake_resolver_host(host, port):
        return ["10.0.0.5"]

    ok, reason = verify_local_endpoint(
        "http://gpu-box.local:11434",
        trusted_private_hosts=["gpu-box.local"],
        resolver=fake_resolver_host,
    )
    assert ok is True

    # Public IP marked by admin in trusted_private_hosts is STILL NOT local (public is never local)
    def fake_public_resolver(host, port):
        return ["8.8.8.8"]

    ok, reason = verify_local_endpoint(
        "http://8.8.8.8:11434",
        trusted_private_hosts=["8.8.8.8"],
        resolver=fake_public_resolver,
    )
    assert ok is False
    assert "public IP" in reason


def test_dns_rebinding_refused_at_call_time(monkeypatch):
    """DNS changes between checks: initial returns 127.0.0.1, at call time returns public IP -> refused."""
    dns_calls = 0

    def fake_resolver(host, port):
        nonlocal dns_calls
        dns_calls += 1
        if host == "ollama.local":
            return ["93.184.216.34"]  # Rebound to public IP!
        return ["127.0.0.1"]

    chain = [
        {
            "provider": "ollama_rebound",
            "model": "ollama/llama3",
            "api_key_env": None,
            "api_base": "http://ollama.local:11434",
            "local": True,
        },
        {
            "provider": "ollama_fallback",
            "model": "ollama/qwen",
            "api_key_env": None,
            "api_base": "http://127.0.0.1:11434",
            "local": True,
        },
    ]

    completion_calls = []

    def fake_completion(**kw):
        completion_calls.append(kw)
        return NS(
            choices=[NS(message=NS(content="safe local response", tool_calls=None))],
            usage=NS(prompt_tokens=10, completion_tokens=5, total_tokens=15),
        )

    monkeypatch.setattr(rl, "_completion", fake_completion)

    events = []
    router = AgentOSRouterLLM(
        chain=chain,
        local_only=True,
        resolver=fake_resolver,
        on_call=events.append,
    )

    # Calling for secret data (local_only=True)
    res = router.call("process secret medical data")
    assert res == "safe local response"

    # Verify that the first provider was refused due to Rule 1 verification at call time
    assert len(events) == 1
    ev = events[0]
    attempts = ev.get("attempts", [])
    assert len(attempts) >= 1
    refused_attempt = attempts[0]
    assert refused_attempt["provider"] == "ollama_rebound"
    assert refused_attempt["error_class"] == "NotLocalError"
    assert "not verified local" in refused_attempt.get("error_message", "")

    # Second provider succeeded
    assert ev["provider"] == "ollama_fallback"
    assert ev["status"] == "ok"


def test_provider_named_local_resolving_public_never_gets_secret(monkeypatch):
    """A provider claiming to be local but resolving to a public IP never gets SECRET data."""
    def fake_resolver(host, port):
        return ["203.0.113.5"]  # Public IP

    chain = [
        {
            "provider": "fake_local",
            "model": "ollama/llama3",
            "api_key_env": None,
            "api_base": "http://fake-local.company.com:11434",
            "local": True,
        }
    ]

    events = []
    router = AgentOSRouterLLM(
        chain=chain,
        local_only=True,
        resolver=fake_resolver,
        on_call=events.append,
    )

    with pytest.raises(LLMRefusedError) as exc_info:
        router.call("my secret data")

    assert "secret-labelled input may only go to local providers" in str(exc_info.value)
    assert len(events) == 1
    ev = events[0]
    assert ev["status"] == "failed"
    attempts = ev.get("attempts", [])
    assert attempts[0]["error_class"] == "NotLocalError"


def test_ollama_discovery_parsing_and_tool_support():
    """Ollama discovery parses GET /api/tags and detects tool-calling capabilities."""
    mock_tags_payload = {
        "models": [
            {
                "name": "llama3.2:latest",
                "size": 2019482832,
                "digest": "d0e12345",
                "details": {"family": "llama", "parameter_size": "3B"},
                "capabilities": ["tools", "completion"],
            },
            {
                "name": "deepseek-r1:8b",
                "size": 4900000000,
                "digest": "a1b2c3d4",
                "details": {"family": "deepseek2", "parameter_size": "8B"},
            },
            {
                "name": "qwen2.5:7b",
                "size": 4400000000,
                "digest": "e5f6g7h8",
                "details": {"family": "qwen2", "parameter_size": "7B"},
            },
        ]
    }

    with patch("requests.get") as mock_get:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_tags_payload
        mock_get.return_value = mock_resp

        models = discover_ollama_models(base_url="http://127.0.0.1:11434")

        assert len(models) == 3
        # Model 1 has explicit "tools" in capabilities
        assert models[0]["name"] == "llama3.2:latest"
        assert models[0]["supports_tools"] is True
        assert models[0]["litellm_model"] == "ollama/llama3.2:latest"

        # Model 2 has no tools capability
        assert models[1]["name"] == "deepseek-r1:8b"
        assert models[1]["supports_tools"] is False

        # Model 3 is qwen2.5 (known tool-capable family/name)
        assert models[2]["name"] == "qwen2.5:7b"
        assert models[2]["supports_tools"] is True


def test_ollama_discovery_timeout_handling():
    """Ollama discovery handles timeouts cleanly and returns empty list."""
    import requests

    with patch("requests.get", side_effect=requests.exceptions.Timeout("Connection timed out")):
        models = discover_ollama_models(base_url="http://127.0.0.1:11434")
        assert models == []


def test_data_residency_confidential_local_only(monkeypatch):
    """Data residency option routes CONFIDENTIAL data to local providers only."""
    # When disabled (default)
    monkeypatch.delenv("AGENTOS_CONFIDENTIAL_LOCAL_ONLY", raising=False)
    set_system_settings_cache(SystemSettings(confidential_local_only=False))
    assert is_confidential_local_only() is False

    # When enabled via settings
    set_system_settings_cache(SystemSettings(confidential_local_only=True))
    assert is_confidential_local_only() is True

    # When enabled via environment variable
    set_system_settings_cache(SystemSettings(confidential_local_only=False))
    monkeypatch.setenv("AGENTOS_CONFIDENTIAL_LOCAL_ONLY", "1")
    assert is_confidential_local_only() is True


def test_agent_tool_support_warning():
    """Agent using tools on a model without tool-calling support generates a warning."""
    from agentos_server.routes_v2.flows import _check_agent_tool_support

    # deepseek-r1 does not support tools
    nodes_deepseek = {
        "n1": {
            "type": "agent",
            "config": {
                "name": "Researcher",
                "model": "deepseek-r1",
                "tools": ["fetch_url"],
            },
        }
    }
    warnings = _check_agent_tool_support(nodes_deepseek)
    assert len(warnings) == 1
    assert "does not report tool-calling support" in warnings[0]

    # llama3.2 does support tools -> no warning
    nodes_llama = {
        "n1": {
            "type": "agent",
            "config": {
                "name": "Researcher",
                "model": "llama3.2",
                "tools": ["fetch_url"],
            },
        }
    }
    assert _check_agent_tool_support(nodes_llama) == []

    # Model with no tools attached -> no warning
    nodes_no_tools = {
        "n1": {
            "type": "agent",
            "config": {
                "name": "Researcher",
                "model": "deepseek-r1",
                "tools": [],
            },
        }
    }
    assert _check_agent_tool_support(nodes_no_tools) == []


def test_rule1_base_url_rewriting_for_dns_toctou():
    """Point 4 review: http:// base URLs with hostnames are rewritten to checked IP; https:// kept for SNI."""
    # 1. http with hostname rewritten to IP
    rewritten = rewrite_local_http_url("http://gpu-box.local:11434/v1", "192.168.1.100")
    assert rewritten == "http://192.168.1.100:11434/v1"

    # 2. http with IPv6 literal formatted with brackets
    rewritten_v6 = rewrite_local_http_url("http://ollama-box.lan:11434", "::1")
    assert rewritten_v6 == "http://[::1]:11434"

    # 3. http with already-IP hostname is untouched
    unchanged_ip = rewrite_local_http_url("http://127.0.0.1:11434", "127.0.0.1")
    assert unchanged_ip == "http://127.0.0.1:11434"

    # 4. https endpoints are NOT rewritten to IP (preserves TLS SNI & cert hostname verification)
    https_kept = rewrite_local_http_url("https://secure-local.internal:8443/v1", "10.0.0.50")
    assert https_kept == "https://secure-local.internal:8443/v1"

    # 5. verify_local_endpoint exposes .verified_ip
    res = verify_local_endpoint("http://localhost:11434", resolver=lambda h, p: ["127.0.0.1"])
    assert res.ok is True
    assert res.verified_ip == "127.0.0.1"
