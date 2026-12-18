"""CI test for Use Case 24 (5.4): security-advisory-digest official pack (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = (
    Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "24-pack-security-advisory-digest"
)


def test_usecase_24_pack_security_advisory_digest():
    spec = importlib.util.spec_from_file_location("usecase_24_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
