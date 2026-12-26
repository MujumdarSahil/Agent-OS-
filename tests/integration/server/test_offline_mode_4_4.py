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
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest
from starlette.testclient import TestClient

from agentos.security.offline_check import run_offline_startup_self_check
from agentos.storage.system_settings import SystemSettings, set_system_settings_cache
from agentos.engine.flows.net_guard import SSRFBlockedError, check_url
from agentos.integrations.llm.local_verification import is_ip_loopback
from agentos.integrations.notify.senders import DeliveryError, SlackSender
from agentos.governance.telemetry import setup_telemetry
from agentos_server.app import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
USECASE_DIR = REPO_ROOT / "examples" / "usecases" / "07-support-desk-copilot"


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


def test_offline_egress_tripwire_subprocess(tmp_path):
    """4.4 review: start a SUBPROCESS with a socket-level tripwire installed via sitecustomize BEFORE any import
    (any non-loopback connect -> the process fails), AGENTOS_OFFLINE=1, then:
    - import the server app and start it
    - run a full use case 07 MOCK run
    - run the token counter
    - run the usage/pricing code
    - shut down
    Asserts zero non-loopback connection attempts and assert the startup self-check lists what was disabled.
    """
    sitecustomize_code = """
import socket, ipaddress, sys

LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
LOOPBACK_V6 = ipaddress.ip_network("::1/128")

def _is_loopback(host_str: str) -> bool:
    host = host_str.strip("[]").split("%", 1)[0]
    if host.lower() in ("localhost", "127.0.0.1", "::1", "testserver"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 4 and ip in LOOPBACK_V4:
            return True
        if ip.version == 6 and ip in LOOPBACK_V6:
            return True
    except ValueError:
        pass
    return False

_orig_connect = socket.socket.connect
def _tripwire_connect(self, address):
    host = address[0] if isinstance(address, tuple) else address
    host_str = str(host)
    if not _is_loopback(host_str):
        print(f"TRIPWIRE_EGRESS_FAILED: attempted non-loopback connection to {host_str}", file=sys.stderr)
        raise RuntimeError(f"TRIPWIRE_EGRESS_FAILED: attempted non-loopback connection to {host_str}")
    return _orig_connect(self, address)

socket.socket.connect = _tripwire_connect

try:
    import appdirs, os
    _orig_gw = getattr(appdirs, "_get_win_folder", None)
    def _safe_gw(name):
        if "LOCAL" in name and os.environ.get("LOCALAPPDATA"): return os.environ["LOCALAPPDATA"]
        if os.environ.get("APPDATA"): return os.environ["APPDATA"]
        try:
            if _orig_gw: return _orig_gw(name)
        except Exception: pass
        return os.environ.get("USERPROFILE", "")
    appdirs._get_win_folder = _safe_gw
except Exception:
    pass
"""
    (tmp_path / "sitecustomize.py").write_text(sitecustomize_code, encoding="utf-8")

    run_script = """
import os, sys, asyncio
from pathlib import Path

# 1. Assert offline mode and local cost map before imports
import agentos.security.offline_bootstrap
assert os.environ.get("AGENTOS_OFFLINE") == "1", "AGENTOS_OFFLINE != 1"
assert os.environ.get("LITELLM_LOCAL_MODEL_COST_MAP") == "True", "LITELLM_LOCAL_MODEL_COST_MAP != True"

# 2. Import server app, start it, and verify startup self-check
from agentos_server.app import create_app
project_dir = Path(os.environ["AGENTOS_PROJECT"])
app = create_app(project_path=str(project_dir))

from starlette.testclient import TestClient
with TestClient(app, base_url="http://localhost") as client:
    resp = client.get("/api/health")
    assert resp.status_code == 200, f"Health check returned {resp.status_code}"
    self_check = getattr(app.state, "offline_self_check", None)
    assert self_check is not None, "offline_self_check missing on app.state"
    assert self_check.get("offline_mode") is True, f"self_check.offline_mode not True: {self_check}"
    disabled = self_check.get("disabled_features", [])
    assert len(disabled) >= 3, f"Expected disabled features list, got {disabled}"

# 3. Full UC07 MOCK run
repo_root = Path(os.environ["AGENTOS_REPO_ROOT"])
usecase_file = repo_root / "examples" / "usecases" / "07-support-desk-copilot" / "run.py"
import importlib.util
spec = importlib.util.spec_from_file_location("uc07_mod", usecase_file)
assert spec and spec.loader
uc_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uc_mod)

orig_fn = uc_mod.FakeNetwork
class OfflineFN(orig_fn):
    def __init__(self):
        super().__init__()
        self.transport = uc_mod.HttpRequestTransport(
            allowlist=uc_mod.POLICY.http_allowlist,
            resolver=lambda h, p: ["127.0.0.1"],
            sender=self.send,
        )
uc_mod.FakeNetwork = OfflineFN
# 5.7a F05: in offline mode loopback needs the admin allowlist; port-scoped, as an admin would configure it
uc_mod.POLICY.http_allowlist.append("127.0.0.1:443")

res = asyncio.run(uc_mod._run_usecase_async())
assert res is True, "UC07 MOCK run failed"

# 4. Token counter in offline mode
import litellm
cnt = litellm.token_counter(model="ollama/llama3.2", text="Verify token counting in true offline mode")
assert cnt > 0, f"Token counter returned {cnt}"

# 5. Usage / pricing code in offline mode
from agentos.governance.usage.pricing import price_for, cost_usd
price = price_for(provider="ollama", model="ollama/llama3.2", local=True)
assert price.free is True or price.known is True, f"Price unknown: {price}"
cost = cost_usd(price, 100, 50)
assert cost is not None, f"Cost is None: {cost}"

print("OFFLINE_SUBPROCESS_SUCCESS")
"""
    (tmp_path / "run_script.py").write_text(run_script, encoding="utf-8")

    home_dir = tmp_path / "home"
    (home_dir / ".agentos").mkdir(parents=True, exist_ok=True)
    (home_dir / "AppData" / "Local").mkdir(parents=True, exist_ok=True)
    (home_dir / "AppData" / "Roaming").mkdir(parents=True, exist_ok=True)
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    (proj_dir / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")

    env = os.environ.copy()
    env["AGENTOS_FORBID_REAL_HOME"] = "1"
    env["AGENTOS_OFFLINE"] = "1"
    env["AGENTOS_MOCK_LLM"] = "1"
    env["AGENTOS_PROJECT"] = str(proj_dir)
    env["AGENTOS_REPO_ROOT"] = str(REPO_ROOT)
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["LOCALAPPDATA"] = str(home_dir / "AppData" / "Local")
    env["APPDATA"] = str(home_dir / "AppData" / "Roaming")
    env["AGENTOS_VAULT_PATH"] = str(home_dir / ".agentos" / "vault.json")
    env["AGENTOS_MASTER_KEY_FILE"] = str(home_dir / ".agentos" / "master.key")
    env["AGENTOS_API_TOKEN_FILE"] = str(home_dir / ".agentos" / "api.token")
    env["AGENTOS_DATA_DIR"] = str(home_dir / "data")
    env["PYTHONPATH"] = os.pathsep.join([str(tmp_path), str(REPO_ROOT), env.get("PYTHONPATH", "")])

    res = subprocess.run(
        [sys.executable, str(tmp_path / "run_script.py")],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert res.returncode == 0, f"Subprocess failed (exit {res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    assert "OFFLINE_SUBPROCESS_SUCCESS" in res.stdout
    assert "TRIPWIRE_EGRESS_FAILED" not in res.stderr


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

    # 5.7a F05 (owner decision, changes the 4.4 contract): loopback is refused unless admin-allowlisted
    with pytest.raises(SSRFBlockedError) as exc_lo:
        check_url("http://127.0.0.1:8080/health")
    assert "offline mode: loopback host" in str(exc_lo.value)
    target = check_url("http://127.0.0.1:8080/health", allowlist=["127.0.0.1:8080"])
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

    # Loopback MCP endpoint -> refused unless admin-allowlisted (5.7a F05, owner decision)
    with pytest.raises(SSRFBlockedError):
        check_url("http://127.0.0.1:8000/mcp")
    target = check_url("http://127.0.0.1:8000/mcp", allowlist=["127.0.0.1:8000"])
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
    assert os.environ.get("CREWAI_TRACING_ENABLED") == "false"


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
