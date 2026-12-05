"""CI test for Use Case 22 (5.4): phishing-triage official pack (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "22-pack-phishing-triage"


def test_usecase_22_pack_phishing_triage():
    spec = importlib.util.spec_from_file_location("usecase_22_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
