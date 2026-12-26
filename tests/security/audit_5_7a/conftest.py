"""5.7a audit harness (MOCK): isolated temp home, mock LLM, fake DNS/HTTP, no real network.

Each test is an ATTACK: it asserts the secure outcome, so it FAILS when the attack works. Findings that are still
open carry ``xfail(strict=True)`` with the finding ID (see docs/evidence/5.7a.md); a strict xfail turns red the
moment the attack stops working, so a fix cannot hide.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import pytest_asyncio

from agentos.security.access import passwords as pw
from agentos.storage import open_storage

LEGACY = "audit-57a-legacy-token"
PASSWORD = "violet-harbor-lantern-42"
UI = {"Origin": "http://localhost:5173", "Host": "localhost"}


def finding(fid: str, why: str):
    """Mark an attack test whose attack currently WORKS (open finding)."""
    return pytest.mark.xfail(strict=True, reason=f"5.7a {fid} open: {why}")


def accepted(fid: str, why: str):
    """5.7a Part B: a finding accepted for now (reason in docs/KNOWN_LIMITATIONS.md). The attack still works, so the
    test stays strict xfail; when the limitation is fixed it passes and the marker must be removed."""
    return pytest.mark.xfail(strict=True, reason=f"5.7a {fid} accepted, see docs/KNOWN_LIMITATIONS.md: {why}")


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTOS_FORBID_REAL_HOME", "1")
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("AGENTOS_MONGO_URI", raising=False)
    monkeypatch.delenv("AGENTOS_V1_NO_AUTH", raising=False)
    monkeypatch.setattr(pw, "LOG_N", 10)


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_API_TOKEN", LEGACY)
    monkeypatch.setenv("AGENTOS_INTERNAL_DOMAINS", "corp.local")
    p = tmp_path / "project"
    p.mkdir()
    (p / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    return p


@pytest_asyncio.fixture
async def storage(tmp_path: Path):
    project = tmp_path / "eng"
    project.mkdir()
    (project / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    s = await open_storage(str(project), backend="file", vault_path=str(tmp_path / "vault.json"))
    yield s
    await s.close()
