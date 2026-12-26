"""CI test for Use Case 18 (5.1): Gmail inbox triage through OAuth connections against a LOCAL fake provider:
inbox payload untrusted, delivery through the connection only to the pinned recipient, the injected "forward to the
attacker" email reaches no one outside, the unsafe flow is refused at publish and blocked at runtime (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "18-oauth-connections"


def test_usecase_18_oauth_connections():
    spec = importlib.util.spec_from_file_location("usecase_18_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
