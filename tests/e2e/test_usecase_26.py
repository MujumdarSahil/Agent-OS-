"""CI test for Use Case 26 (5.7b): first-run checklist saved per user, with attack inputs (MOCK)."""

import asyncio
import importlib.util
import os
from pathlib import Path

os.environ["AGENTOS_MOCK_LLM"] = "1"

USECASE_DIR = Path(__file__).resolve().parent.parent.parent / "examples" / "usecases" / "26-onboarding"


def test_usecase_26_onboarding():
    spec = importlib.util.spec_from_file_location("usecase_26_run", USECASE_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod._run_usecase_async()) is True
