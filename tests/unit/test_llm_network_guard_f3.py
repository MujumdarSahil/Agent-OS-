"""Security review 2026-12-25, F3: the root conftest fails any test that contacts a public LLM provider."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

INNER = '''
import http.client, socket, urllib.request
import pytest

def test_swallowed():
    try:
        urllib.request.urlopen("https://api.openai.com/v1/models", timeout=3)
    except Exception:
        pass

def test_mock_switched_off(monkeypatch):
    monkeypatch.setenv("AGENTOS_MOCK_LLM", "0")
    with pytest.raises(OSError):
        socket.create_connection(("api.groq.com", 443), timeout=3)

def test_local_is_fine():
    assert socket.getaddrinfo("127.0.0.1", 80)
'''


def test_guard_fails_a_test_that_contacts_a_provider(tmp_path):
    f = tmp_path / "test_inner.py"
    f.write_text(INNER, encoding="utf-8")
    env = {**os.environ, "AGENTOS_MOCK_LLM": "1"}
    r = subprocess.run([sys.executable, "-m", "pytest", "-p", "conftest", "-p", "no:cacheprovider", "-q",
                        "--rootdir", str(tmp_path), "-c", os.devnull, str(f)],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert "2 failed, 1 passed" in r.stdout, r.stdout + r.stderr
    assert "LLM PROVIDER GUARD" in r.stdout and "api.openai.com" in r.stdout and "api.groq.com" in r.stdout
