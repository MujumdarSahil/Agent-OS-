"""5.7a area 8: dangerous defaults and supply chain (MOCK; reads repo files and the built app only)."""

from __future__ import annotations

import inspect
import re
import subprocess
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from .conftest import PASSWORD, accepted

ROOT = Path(__file__).resolve().parents[3]


def test_c1_default_bind_address_is_loopback():
    from agentos.cli import serve

    fns = [f for _, f in inspect.getmembers(serve, inspect.isfunction) if "host" in inspect.signature(f).parameters]
    assert fns
    for f in fns:
        default = inspect.signature(f).parameters["host"].default
        if default is not inspect.Parameter.empty:
            assert default in ("127.0.0.1", "localhost", "::1"), (f.__name__, default)


def test_c2_compose_services_publish_on_loopback_only():
    for name in ("compose.mongo.yml", "compose.redis.yml"):
        text = (ROOT / "deploy" / "docker" / name).read_text(encoding="utf-8")
        ports = re.findall(r'^\s*-\s*"([^"]+)"\s*$', text, re.M)
        published = [p for p in ports if p.count(":") >= 1 and not p.startswith("--")]
        assert published and all(p.startswith("127.0.0.1:") for p in published), (name, published)


def test_c3_secret_files_are_ignored_and_untracked():
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.splitlines()
    bad = [t for t in tracked if re.search(r"(^|/)\.env(\.|$)(?!example)", t) or t.endswith(("master.key", "api.token"))
           or t.endswith("vault.json")]
    assert bad == [], bad


def _client(app, **h):
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", **h})


@pytest.mark.asyncio
async def test_c4_cors_refuses_foreign_origins(project):
    from agentos_server.app import create_app

    app = create_app(str(project))
    async with _client(app) as c:
        for origin in ("http://evil.example", "null", "http://localhost.evil.example", "http://127.0.0.1.nip.io"):
            r = await c.options("/api/v2/flows", headers={"Origin": origin, "Access-Control-Request-Method": "GET"})
            assert r.headers.get("access-control-allow-origin") is None, origin


@pytest.mark.asyncio
async def test_c5_dev_cors_origins_only_in_dev_mode(project, monkeypatch):
    monkeypatch.delenv("AGENTOS_DEV", raising=False)
    from agentos_server.app import create_app

    app = create_app(str(project))
    await app.state.access.create_user("victim", None, "admin", PASSWORD)
    async with _client(app) as c:
        r = await c.post("/api/v2/auth/login", json={"username": "victim", "password": PASSWORD},
                         headers={"Origin": "http://localhost:5173"})
        assert r.status_code == 200
        me = await c.get("/api/v2/auth/me", headers={"Origin": "http://localhost:3000"})
        assert me.headers.get("access-control-allow-origin") is None, "foreign local port can read /auth/me"
    # 5.7a F07 fix: `serve --dev` (AGENTOS_DEV=1) still allows the Vite dev server
    monkeypatch.setenv("AGENTOS_DEV", "1")
    dev = create_app(str(project))
    async with _client(dev) as c:
        r = await c.options("/api/v2/flows", headers={"Origin": "http://localhost:5173",
                                                      "Access-Control-Request-Method": "GET"})
        assert r.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_c6_debug_off_and_no_tracebacks(project):
    from agentos_server.app import create_app

    app = create_app(str(project))
    assert app.debug is False


@accepted("F08", "Python runtime dependencies use floors only (no lock file / hashes); a compromised or "
                "vulnerable future release is installed automatically")
def test_c7_runtime_dependencies_are_pinned():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    block = text.split("dependencies = [", 1)[1].split("]", 1)[0]
    deps = re.findall(r'"([^"]+)"', block)
    loose = [d for d in deps if "==" not in d]
    has_lock = any((ROOT / n).exists() for n in ("requirements.lock", "uv.lock", "poetry.lock", "requirements-lock.txt"))
    assert loose == [] or has_lock, loose


def test_c8_ui_dependencies_locked():
    assert (ROOT / "ui" / "package-lock.json").exists()
